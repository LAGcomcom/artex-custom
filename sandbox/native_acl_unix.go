//go:build linux

package sandbox

import (
	"errors"
	"os"
)

// Linux native directories use Unix ownership and mode bits.
func protectNativeDir(_ string) error { return nil }

func syncNativeDir(root *os.Root) error {
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}
