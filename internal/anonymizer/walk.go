package anonymizer

import (
	"io/fs"
	"os"
	"path/filepath"
)

// targetExtensions lists the file types worth scanning: Puppet manifests,
// Hiera/facts data and templates.
var targetExtensions = map[string]bool{
	".pp":   true,
	".yaml": true,
	".yml":  true,
	".json": true,
	".erb":  true,
	".epp":  true,
}

// collectFiles returns every file under root worth scanning. If root is a
// file, it is returned alone regardless of its extension.
func collectFiles(root string) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{root}, nil
	}

	var files []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if targetExtensions[filepath.Ext(path)] {
			files = append(files, path)
		}
		return nil
	})
	return files, err
}
