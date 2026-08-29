// Command puppet-anonymizer replaces sensitive values (hostnames, IPs,
// emails, private keys) found in a Puppet repository with generic
// placeholders, so it can be shared safely for debugging.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/YannLeBezvoet/Puppet-Anonymizer/internal/anonymizer"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("puppet-anonymizer", flag.ExitOnError)
	output := flags.String("output", "", "destination for the anonymized copy (default: <source>-anonymized)")
	inPlace := flags.Bool("in-place", false, "anonymize the given path directly instead of writing a copy")
	dryRun := flags.Bool("dry-run", false, "report what would be anonymized without writing anything")
	entropy := flags.Bool("entropy", false, "also flag high-entropy quoted strings as likely secrets (noisier, more false positives)")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: puppet-anonymizer [flags] <path-to-repo-or-file>")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}

	if flags.NArg() != 1 {
		flags.Usage()
		return fmt.Errorf("expected exactly one path argument")
	}
	source := flags.Arg(0)

	if *inPlace && *output != "" {
		return fmt.Errorf("--output cannot be used together with --in-place")
	}

	dest := *output
	if dest == "" && !*inPlace {
		dest = defaultOutput(source)
	}

	report, err := anonymizer.Run(anonymizer.Options{
		Source:  source,
		Output:  dest,
		InPlace: *inPlace,
		DryRun:  *dryRun,
		Entropy: *entropy,
	})
	if err != nil {
		return err
	}

	printReport(report, source, dest, *inPlace, *dryRun)
	return nil
}

// defaultOutput derives "<source>-anonymized" for a directory, or
// "<name>-anonymized<ext>" for a file, next to the original.
func defaultOutput(source string) string {
	trimmed := strings.TrimRight(source, string(filepath.Separator))
	ext := filepath.Ext(trimmed)
	base := strings.TrimSuffix(trimmed, ext)
	return base + "-anonymized" + ext
}

func printReport(report *anonymizer.Report, source, dest string, inPlace, dryRun bool) {
	switch {
	case dryRun:
		fmt.Println("dry run — no files written")
	case inPlace:
		fmt.Printf("anonymized %s in place\n", source)
	default:
		fmt.Printf("anonymized copy written to %s\n", dest)
	}

	findings := report.Findings()
	if len(findings) == 0 {
		fmt.Println("nothing sensitive detected")
		return
	}
	fmt.Println("\nfindings:")
	for _, f := range findings {
		fmt.Printf("  %-10s %d occurrence(s), %d distinct value(s)\n", f.Category, f.Occurrences, f.Distinct)
	}
}
