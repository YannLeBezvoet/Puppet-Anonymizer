package anonymizer

// Report collects, per category, how many sensitive values were found and
// replaced while anonymizing.
type Report struct {
	occurrences map[category]int
	distinct    map[category]map[string]bool
}

func newReport() *Report {
	return &Report{
		occurrences: make(map[category]int),
		distinct:    make(map[category]map[string]bool),
	}
}

func (r *Report) record(m match) {
	r.occurrences[m.category]++
	if r.distinct[m.category] == nil {
		r.distinct[m.category] = make(map[string]bool)
	}
	r.distinct[m.category][m.value] = true
}

// Finding summarizes how many times one category of sensitive data was
// found and replaced.
type Finding struct {
	Category    string
	Occurrences int
	Distinct    int
}

// Findings returns a stable, priority-ordered summary, omitting categories
// with no occurrences.
func (r *Report) Findings() []Finding {
	var findings []Finding
	for _, d := range detectors {
		count := r.occurrences[d.category]
		if count == 0 {
			continue
		}
		findings = append(findings, Finding{
			Category:    string(d.category),
			Occurrences: count,
			Distinct:    len(r.distinct[d.category]),
		})
	}
	return findings
}
