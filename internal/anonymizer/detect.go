package anonymizer

import (
	"regexp"
	"sort"
)

type category string

const (
	categoryPEMBlock category = "pem_block"
	categoryEmail    category = "email"
	categoryIPv4     category = "ipv4"
	categoryFQDN     category = "fqdn"
)

// detectors are ordered by priority: when two matches overlap, the one
// found by the earlier detector in this slice wins.
var detectors = []struct {
	category category
	pattern  *regexp.Regexp
}{
	{categoryPEMBlock, regexp.MustCompile(`(?s)-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----`)},
	{categoryEmail, regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)},
	{categoryIPv4, regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)},
	// Requires at least 3 labels (2 dots) so plain public domains like
	// "github.com" are left alone; internal FQDNs are rarely just two labels.
	{categoryFQDN, regexp.MustCompile(`\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){2,}[A-Za-z]{2,}\b`)},
}

// ipv4Allowlist holds addresses that carry no identifying information and
// should be left untouched.
var ipv4Allowlist = map[string]bool{
	"127.0.0.1":       true,
	"0.0.0.0":         true,
	"255.255.255.255": true,
}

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
		for _, loc := range d.pattern.FindAllStringIndex(text, -1) {
			value := text[loc[0]:loc[1]]
			if d.category == categoryIPv4 && ipv4Allowlist[value] {
				continue
			}
			matches = append(matches, match{
				start:    loc[0],
				end:      loc[1],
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
