package anonymizer

import (
	"fmt"
	"os"
)

// Options controls a single anonymization run.
type Options struct {
	Source  string // file or directory to anonymize
	Output  string // destination for the anonymized copy; ignored when InPlace is true
	InPlace bool   // transform Source directly instead of writing a copy
	DryRun  bool   // report findings without writing any output
	Entropy bool   // also flag high-entropy quoted strings as likely secrets
}

// Run anonymizes Source according to opts and returns a summary report.
func Run(opts Options) (*Report, error) {
	salt, err := loadOrCreateSalt(opts.Source)
	if err != nil {
		return nil, fmt.Errorf("preparing salt: %w", err)
	}

	dest := opts.Source
	if !opts.InPlace && !opts.DryRun {
		dest = opts.Output
		if err := copyTree(opts.Source, dest); err != nil {
			return nil, fmt.Errorf("copying %s to %s: %w", opts.Source, dest, err)
		}
	}

	files, err := collectFiles(dest)
	if err != nil {
		return nil, fmt.Errorf("scanning %s: %w", dest, err)
	}

	report := newReport()
	for _, path := range files {
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", path, err)
		}

		anonymized := anonymizeText(string(content), salt, report, opts.Entropy)
		if opts.DryRun {
			continue
		}

		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("stating %s: %w", path, err)
		}
		if err := os.WriteFile(path, []byte(anonymized), info.Mode().Perm()); err != nil {
			return nil, fmt.Errorf("writing %s: %w", path, err)
		}
	}
	return report, nil
}
