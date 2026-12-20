//go:build unix

package evidence

import (
	"errors"
	"os"
)

// syncDir flushes a directory entry so a body that was just renamed into place
// survives a crash. Windows has its own file (see syncdir_other.go).
func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
