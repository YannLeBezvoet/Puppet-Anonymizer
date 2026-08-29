package anonymizer

import (
	"regexp"
	"sort"
)

type category string

const (
	categoryPEMBlock      category = "pem_block"
	categorySSHPublicKey  category = "ssh_public_key"
	categoryHash          category = "hash"
	categorySecret        category = "secret"
	categoryEmail         category = "email"
	categoryIPv4          category = "ipv4"
	categoryFQDN          category = "fqdn"
	categoryEntropySecret category = "entropy_secret"
)

// categoryOrder is the stable display order for reports, independent of
// which detector list (always-on or optional) a category comes from.
var categoryOrder = []category{
	categoryPEMBlock,
	categorySSHPublicKey,
	categoryHash,
	categorySecret,
	categoryEmail,
	categoryIPv4,
	categoryFQDN,
	categoryEntropySecret,
}

// detector describes one pattern-based check. group selects which regexp
// submatch is the replaceable span (0 = whole match). minEntropy, when
// greater than 0, additionally requires the matched value's Shannon entropy
// to reach that many bits per byte before it counts as a match.
type detector struct {
	category   category
	pattern    *regexp.Regexp
	group      int
	minEntropy float64
}

// detectors are always applied, ordered by priority: when two matches start
// at the same offset, the one found by the earlier detector in this slice
// wins.
var detectors = []detector{
	{category: categoryPEMBlock, pattern: regexp.MustCompile(`(?s)-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----`)},
	{category: categorySSHPublicKey, pattern: regexp.MustCompile(`\bssh-(?:rsa|dss|ed25519|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/]+={0,2}(?:\s+[^'"\s]+)?`)},
	// glibc/Apache crypt-style password hashes: $id$salt$hash, with an
	// optional $rounds=N$ segment (id 1=md5, 5=sha256, 6=sha512, apr1).
	{category: categoryHash, pattern: regexp.MustCompile(`\$(?:1|5|6|apr1)\$(?:rounds=\d+\$)?[./A-Za-z0-9]+\$[./A-Za-z0-9]+`)},
	// bcrypt: $2a$/$2b$/$2x$/$2y$ + 2-digit cost + one 53-char field.
	{category: categoryHash, pattern: regexp.MustCompile(`\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}`)},
	// Bare hex digests at the canonical MD5/SHA1/SHA256/SHA512 lengths
	// (also matches git commit SHAs, which use the same SHA1/SHA256 shape).
	{category: categoryHash, pattern: regexp.MustCompile(`\b[0-9a-fA-F]{128}\b|\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{32}\b`)},
	// Matches a quoted value assigned to a key/variable whose name looks
	// like a credential (password, token, api_key...), in both Puppet
	// (`$x = '...'`, `x => '...'`) and Hiera/YAML (`x: '...'`) syntax.
	// Group 1 is the value alone, so the surrounding quotes are preserved.
	{category: categorySecret, pattern: regexp.MustCompile(`(?i)\b[\w-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential[s]?|passphrase)[\w-]*\s*(?:=>|:|=)\s*['"]([^'"\n]*)['"]`), group: 1},
	{category: categoryEmail, pattern: regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)},
	{category: categoryIPv4, pattern: regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)},
	// Requires at least 3 labels (2 dots) so plain public domains like
	// "github.com" are left alone; internal FQDNs are rarely just two labels.
	{category: categoryFQDN, pattern: regexp.MustCompile(`\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){2,}[A-Za-z]{2,}\b`)},
}

// ipv4Allowlist holds addresses that carry no identifying information and
// should be left untouched.
var ipv4Allowlist = map[string]bool{
	"127.0.0.1":       true,
	"0.0.0.0":         true,
	"255.255.255.255": true,
}

// pureInterpolation matches a value that is entirely a Puppet variable
// reference (e.g. "${db_password}" or "$db_password") rather than a
// literal. Such values must be left untouched: replacing them would turn a
// dynamic reference into a static string and change the manifest's
// behavior, not just anonymize it. The real literal, if any, lives at the
// variable's definition and gets caught there instead.
var pureInterpolation = regexp.MustCompile(`^\$\{[^}]*\}$|^\$[A-Za-z_][\w:]*$`)

type match struct {
	start, end int
	priority   int
	category   category
	value      string
}

// findMatches returns every active match in text, sorted by start offset
// and, for ties, by detector priority (lower wins). Entropy-based detectors
// are only included when useEntropy is true.
func findMatches(text string, useEntropy bool) []match {
	active := make([]detector, 0, len(detectors)+len(entropyDetectors))
	active = append(active, detectors...)
	if useEntropy {
		active = append(active, entropyDetectors...)
	}

	var matches []match
	for priority, d := range active {
		for _, loc := range d.pattern.FindAllStringSubmatchIndex(text, -1) {
			start, end := loc[2*d.group], loc[2*d.group+1]
			if start < 0 {
				continue
			}
			value := text[start:end]
			if d.category == categoryIPv4 && ipv4Allowlist[value] {
				continue
			}
			if pureInterpolation.MatchString(value) {
				continue
			}
			if d.minEntropy > 0 && shannonEntropy(value) < d.minEntropy {
				continue
			}
			matches = append(matches, match{
				start:    start,
				end:      end,
				priority: priority,
				category: d.category,
				value:    value,
			})
		}
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].start != matches[j].start {
			return matches[i].start < matches[j].start
		}
		return matches[i].priority < matches[j].priority
	})
	return matches
}
