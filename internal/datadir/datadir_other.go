//go:build !windows

package datadir

import (
	"errors"
	"os"
)

func ensure(path string) error { return os.MkdirAll(path, 0o700) }

func check(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o022 != 0 {
		return errors.New("other users of this computer can write to it")
	}
	return nil
}
