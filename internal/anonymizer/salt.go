package anonymizer

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

const saltSize = 32

// saltStore returns the directory where per-source salts are kept, outside
// of any directory the user might later share.
func saltStore() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolving config dir: %w", err)
	}
	return filepath.Join(dir, "puppet-anonymizer", "salts"), nil
}

// loadOrCreateSalt returns a random salt tied to sourcePath, creating it on
// first use. The same source always yields the same salt, so placeholders
// stay stable across re-runs, while different sources never share one.
func loadOrCreateSalt(sourcePath string) ([]byte, error) {
	abs, err := filepath.Abs(sourcePath)
	if err != nil {
		return nil, fmt.Errorf("resolving source path: %w", err)
	}

	dir, err := saltStore()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating salt store: %w", err)
	}

	key := sha256.Sum256([]byte(abs))
	saltPath := filepath.Join(dir, hex.EncodeToString(key[:])+".salt")

	if data, err := os.ReadFile(saltPath); err == nil {
		return data, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("reading salt: %w", err)
	}

	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generating salt: %w", err)
	}
	if err := os.WriteFile(saltPath, salt, 0o600); err != nil {
		return nil, fmt.Errorf("saving salt: %w", err)
	}
	return salt, nil
}
