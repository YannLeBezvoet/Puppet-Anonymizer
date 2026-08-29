package anonymizer

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
)

// rfc5737Ranges are the IPv4 blocks reserved for documentation (RFC 5737),
// safe to use in shared output.
var rfc5737Ranges = [3]string{"192.0.2", "198.51.100", "203.0.113"}

// anonymizeText replaces every detected match in text with a deterministic
// placeholder derived from salt, recording what was found in report.
// useEntropy additionally enables the noisier entropy-based detectors.
func anonymizeText(text string, salt []byte, report *Report, useEntropy bool) string {
	matches := findMatches(text, useEntropy)

	var out []byte
	last := 0
	lastEnd := -1
	for _, m := range matches {
		if m.start < lastEnd {
			continue // overlaps a higher-priority match already applied
		}
		out = append(out, text[last:m.start]...)
		out = append(out, placeholder(m, salt)...)
		last = m.end
		lastEnd = m.end
		report.record(m)
	}
	out = append(out, text[last:]...)
	return string(out)
}

func placeholder(m match, salt []byte) string {
	switch m.category {
	case categoryPEMBlock:
		return "-----BEGIN REDACTED-----\n[removed by puppet-anonymizer]\n-----END REDACTED-----"
	case categorySSHPublicKey:
		keyType, _, _ := strings.Cut(m.value, " ")
		return fmt.Sprintf("%s AAAAREDACTED%s", keyType, digest(salt, m.value, 8))
	case categorySecret, categoryEntropySecret:
		return fmt.Sprintf("REDACTED-%s", digest(salt, m.value, 8))
	case categoryEmail:
		return fmt.Sprintf("user-%s@example.com", digest(salt, m.value, 6))
	case categoryIPv4:
		return fakeIPv4(salt, m.value)
	case categoryFQDN:
		return fmt.Sprintf("host-%s.example.com", digest(salt, m.value, 6))
	default:
		return m.value
	}
}

// digest returns a short, stable, lowercase hex fingerprint of value, salted
// so it cannot be correlated across anonymized repos without the salt.
func digest(salt []byte, value string, length int) string {
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte(value))
	full := fmt.Sprintf("%x", mac.Sum(nil))
	if length > len(full) {
		length = len(full)
	}
	return full[:length]
}

// fakeIPv4 derives a stable replacement address inside the RFC 5737
// documentation ranges, never a network or broadcast address.
func fakeIPv4(salt []byte, value string) string {
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte(value))
	sum := mac.Sum(nil)
	rangeIdx := int(sum[0]) % len(rfc5737Ranges)
	host := int(binary.BigEndian.Uint16(sum[1:3]))%254 + 1
	return fmt.Sprintf("%s.%d", rfc5737Ranges[rangeIdx], host)
}
