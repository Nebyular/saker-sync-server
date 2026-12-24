// Package flock takes an exclusive lock on a file, so two servers can't use one
// data folder at once.
package flock

import (
	"errors"
	"os"
)

// ErrLocked means another process holds the lock.
var ErrLocked = errors.New("another Saker Sync server is using this data folder")

// Lock is a held lock.
type Lock struct{ f *os.File }

// Acquire locks path, creating it if needed. It doesn't wait.
func Acquire(path string) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		return nil, err
	}
	return &Lock{f}, nil
}

// Release unlocks.
func (l *Lock) Release() error {
	unlockFile(l.f)
	return l.f.Close()
}
