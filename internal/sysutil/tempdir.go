package sysutil

import (
	"fmt"
	"os"
)

// TempDir creates a directory for temporary files, which only the current user can access. The cleanup removes it with
// all its content. If the parent directory is empty, the directory is created in that of the system.
func TempDir(parent string, cleanup *Cleanup) (string, error) {
	path, err := os.MkdirTemp(parent, "pallium-")
	if err != nil {
		return "", fmt.Errorf("cannot create a directory for temporary files: %w", err)
	}
	cleanup.Add(func() error {
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("cannot remove the temporary files: %w", err)
		}
		return nil
	})
	return path, nil
}
