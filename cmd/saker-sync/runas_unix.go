//go:build unix

package main

import (
	"fmt"
	"os"
	"syscall"
)

// checkRunAs refuses to work as root in a data folder that belongs to another
// account: whoever controls that account could have put links in it that point
// at root's files.
func checkRunAs(dataDir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	fi, err := os.Stat(dataDir)
	if err != nil {
		return nil // not there yet, or the caller reports it
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		return fmt.Errorf("%s belongs to user %d: run this as that user, not as root (sudo -u '#%d' saker-sync …)", dataDir, st.Uid, st.Uid)
	}
	return nil
}
