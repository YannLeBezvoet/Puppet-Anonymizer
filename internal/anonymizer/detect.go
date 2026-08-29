package anonymizer

import (
	"regexp"
	"sort"
)

type category string

const (
	categoryPEMBlock     category = "pem_block"
	categorySSHPublicKey category = "ssh_public_key"
	categorySecret       category = "secret"
	categoryEmail        category = "email"
	categoryIPv4         category = "ipv4"
	categoryFQDN         category = "fqdn"
)

// detectors are ordered by priority: when two matches start at the same
// offset, the one found by the earlier detector in this slice wins. group
// selects which regexp submatch is the replaceable span (0 = whole match).
var detectors = []struct {
	category category
	pattern  *regexp.Regexp
	group    int
}{
	{categoryPEMBlock, regexp.MustCompile(`(?s)-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----`), 0},
	{categorySSHPublicKey, regexp.MustCompile(`\bssh-(?:rsa|dss|ed25519|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/]+={0,2}(?:\s+[^'"\s]+)?`), 0},
	// Matches a quoted value assigned to a key/variable whose name looks
	// like a credential (password, token, api_key...), in both Puppet
	// (`$x = '...'`, `x => '...'`) and Hiera/YAML (`x: '...'`) syntax.
	// Group 1 is the value alone, so the surrounding quotes are preserved.
	{categorySecret, regexp.MustCompile(`(?i)\b[\w-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential[s]?|passphrase)[\w-]*\s*(?:=>|:|=)\s*['"]([^'"\n]*)['"]`), 1},
	{categoryEmail, regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`), 0},
	{categoryIPv4, regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`), 0},
	// Requires at least 3 labels (2 dots) so plain public domains like
	// "github.com" are left alone; internal FQDNs are rarely just two labels.
	{categoryFQDN, regexp.MustCompile(`\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){2,}[A-Za-z]{2,}\b`), 0},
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

// findMatches returns every detector match in text, sorted by start offset
// and, for ties, by detector priority (lower wins).
func findMatches(text string) []match {
	var matches []match
	for priority, d := range detectors {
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
