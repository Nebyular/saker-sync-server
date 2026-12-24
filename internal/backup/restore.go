package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/store"
)

// Restore replaces the data folder's database, secret and config with a
// backup's. The server must be stopped. The files it replaces are moved to
// dataDir/pre-restore-<time>/, not deleted. It returns that folder's path ("" if
// nothing was replaced) and the backup's creation time.
//
// Admin browser sessions are always signed out. With signOutDevices, every
// device's session ends too, so tokens revoked after the backup was made can't
// come back; devices then sign in again with the passphrase.
func Restore(file, passphrase, dataDir string, signOutDevices bool) (string, time.Time, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", time.Time{}, err
	}
	defer f.Close()
	stage, err := os.MkdirTemp(dataDir, "restore-")
	if err != nil {
		return "", time.Time{}, err
	}
	defer os.RemoveAll(stage)
	created, err := Extract(f, passphrase, stage)
	if err != nil {
		return "", time.Time{}, err
	}
	// Check the database before touching anything.
	st, err := store.Open(filepath.Join(stage, DBName))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("the backup's database won't open: %w", err)
	}
	err = st.IntegrityCheck(context.Background())
	if err == nil {
		err = st.AfterRestore(context.Background())
	}
	if err == nil {
		err = st.ClearAdminSessions(context.Background())
	}
	if err == nil && signOutDevices {
		err = st.SignOutAllDevices(context.Background())
	}
	st.Close()
	if err != nil {
		return "", time.Time{}, err
	}
	os.Remove(filepath.Join(stage, DBName+"-wal"))
	os.Remove(filepath.Join(stage, DBName+"-shm"))

	old := filepath.Join(dataDir, "pre-restore-"+time.Now().UTC().Format("20060102-150405"))
	moved := false
	for _, name := range []string{DBName, DBName + "-wal", DBName + "-shm", SecretName, ConfigName} {
		p := filepath.Join(dataDir, name)
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if !moved {
			if err := os.Mkdir(old, 0o700); err != nil {
				return "", time.Time{}, err
			}
			moved = true
		}
		if err := os.Rename(p, filepath.Join(old, name)); err != nil {
			return "", time.Time{}, err
		}
	}
	for _, name := range []string{DBName, SecretName, ConfigName} {
		src := filepath.Join(stage, name)
		if _, err := os.Stat(src); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := os.Rename(src, filepath.Join(dataDir, name)); err != nil {
			return "", time.Time{}, err
		}
	}
	if src := filepath.Join(stage, TLSKeyName); fileExists(src) {
		dst := tlsKeyPath(dataDir)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return "", time.Time{}, err
		}
		if fileExists(dst) {
			if !moved {
				if err := os.Mkdir(old, 0o700); err != nil {
					return "", time.Time{}, err
				}
				moved = true
			}
			if err := os.Rename(dst, filepath.Join(old, TLSKeyName)); err != nil {
				return "", time.Time{}, err
			}
		}
		if err := os.Rename(src, dst); err != nil {
			return "", time.Time{}, err
		}
		os.Remove(filepath.Join(filepath.Dir(dst), "cert.pem")) // made again from the key
	}
	if !moved {
		old = ""
	}
	return old, created, nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
