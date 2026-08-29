package anonymizer

import (
	"math"
	"regexp"
)

// entropyThreshold is the minimum Shannon entropy (bits per byte) for a
// quoted literal to be flagged as a likely secret. Real generated
// secrets typically score 4.5+; the token-shaped character class below
// already excludes prose, so this mainly filters short/low-variety tokens.
// Same-alphabet non-secrets (UUIDs, commit hashes, base64 blobs) can still
// cross it, which is why this is opt-in.
const entropyThreshold = 4.0

// entropyDetectors are only applied when entropy-based detection is
// explicitly enabled: unlike the keyword/format detectors, they flag any
// sufficiently random-looking quoted literal. The character class is
// restricted to token-like content (letters, digits, and common
// base64/identifier symbols, no spaces) so that ordinary prose — which can
// itself score high on raw Shannon entropy — never becomes a candidate.
var entropyDetectors = []detector{
	{category: categoryEntropySecret, pattern: regexp.MustCompile(`'([A-Za-z0-9+/=_.-]{20,})'`), group: 1, minEntropy: entropyThreshold},
	{category: categoryEntropySecret, pattern: regexp.MustCompile(`"([A-Za-z0-9+/=_.-]{20,})"`), group: 1, minEntropy: entropyThreshold},
}

// shannonEntropy returns the Shannon entropy of s in bits per byte.
func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	entropy := 0.0
	n := float64(len(s))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}
