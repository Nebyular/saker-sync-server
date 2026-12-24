package backup

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
	"github.com/Nebyular/saker-sync-server/internal/datadir"
	"github.com/Nebyular/saker-sync-server/internal/store"
)

// Meta keys.
const (
	metaAutoKey   = "backup.autoKey"
	metaLast      = "backup.last"
	metaLastError = "backup.lastError"
	metaLastFile  = "backup.lastFile"
	metaFiles     = "backup.files" // the automatic backups written, oldest first (JSON)
)

// FileExt is the extension of backup files.
const FileExt = ".sksbak"

// Auto writes backups to a folder on a schedule. The stretched passphrase is
// stored encrypted with a key derived from the server secret, so the server can
// write backups unattended; restoring still needs the passphrase.
type Auto struct {
	Store   *store.Store
	Config  *config.Store
	DataDir string
	SealKey []byte
	Version string
	Log     *slog.Logger
	// DiskSpace reports the free and total bytes of a folder's disk (nil: not checked).
	DiskSpace func(path string) (avail, total uint64, err error)

	mu sync.Mutex // one backup at a time
}

var autoAAD = []byte("saker-sync automatic backup key")

type storedKey struct {
	KDF    KDF    `json:"kdf"`
	Sealed string `json:"sealed"`
}

// SetPassphrase stretches and stores the passphrase for automatic backups.
func (a *Auto) SetPassphrase(ctx context.Context, passphrase string) error {
	k, err := NewKey(passphrase)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(storedKey{k.KDF, base64.StdEncoding.EncodeToString(cryptoutil.Seal(a.SealKey, k.key, autoAAD))})
	return a.Store.SetMeta(ctx, metaAutoKey, string(b))
}

func (a *Auto) key(ctx context.Context) (Key, error) {
	v, err := a.Store.Meta(ctx, metaAutoKey)
	if err != nil {
		return Key{}, err
	}
	if v == "" {
		return Key{}, errors.New("no passphrase is set for automatic backups")
	}
	var sk storedKey
	if err := json.Unmarshal([]byte(v), &sk); err != nil {
		return Key{}, err
	}
	sealed, err := base64.StdEncoding.DecodeString(sk.Sealed)
	if err != nil {
		return Key{}, err
	}
	raw, err := cryptoutil.Open(a.SealKey, sealed, autoAAD)
	if err != nil {
		return Key{}, errors.New("the stored backup key can't be decrypted; set the passphrase again")
	}
	return Key{sk.KDF, raw}, nil
}

// HasPassphrase reports whether automatic backups have a passphrase.
func (a *Auto) HasPassphrase(ctx context.Context) bool {
	v, _ := a.Store.Meta(ctx, metaAutoKey)
	return v != ""
}

// Dir returns the backup folder (the configured one, or data/backups).
func (a *Auto) Dir() string {
	if d := a.Config.Get().BackupDir; d != "" {
		return d
	}
	return filepath.Join(a.DataDir, "backups")
}

// Source returns what a backup reads.
func (a *Auto) Source() Source {
	return Source{Snapshot: a.Store.Snapshot, DataDir: a.DataDir, TempDir: a.DataDir, Version: a.Version}
}

// Status is the state of backups.
type Status struct {
	Last      time.Time
	LastFile  string
	LastError string
}

// Status returns when the last backup was made.
func (a *Auto) Status(ctx context.Context) Status {
	var s Status
	if v, _ := a.Store.Meta(ctx, metaLast); v != "" {
		s.Last, _ = time.Parse(time.RFC3339, v)
	}
	s.LastFile, _ = a.Store.Meta(ctx, metaLastFile)
	s.LastError, _ = a.Store.Meta(ctx, metaLastError)
	return s
}

// Record notes a successful backup (also used for downloads).
func (a *Auto) Record(ctx context.Context, file string) {
	a.Store.SetMeta(ctx, metaLast, time.Now().UTC().Format(time.RFC3339))
	a.Store.SetMeta(ctx, metaLastFile, file)
	a.Store.SetMeta(ctx, metaLastError, "")
}

// RunOnce writes one backup into the folder and prunes old ones.
func (a *Auto) RunOnce(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	path, err := a.runOnce(ctx)
	ctx = context.WithoutCancel(ctx) // note the result even if the caller has gone
	if err != nil {
		a.Store.SetMeta(ctx, metaLastError, time.Now().UTC().Format(time.RFC3339)+": "+err.Error())
		a.Log.Error("backup failed", "err", err)
		return "", err
	}
	a.Record(ctx, path)
	a.Log.Info("backup written", "file", path)
	return path, nil
}

func (a *Auto) runOnce(ctx context.Context) (string, error) {
	k, err := a.key(ctx)
	if err != nil {
		return "", err
	}
	dir := a.Dir()
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if err := datadir.Ensure(dir); err != nil {
			return "", err
		}
	}
	if err := a.CheckSpace(dir); err != nil {
		return "", err
	}
	name := "saker-sync-" + time.Now().UTC().Format("20060102-150405") + FileExt
	final := filepath.Join(dir, name)
	tmp := final + ".partial"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if err := Write(ctx, f, a.Source(), k); err != nil {
		f.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return "", err
	}
	f.Close()
	if err := os.Rename(tmp, final); err != nil {
		return "", err
	}
	a.prune(context.WithoutCancel(ctx), final)
	return final, nil
}

// prune records the backup just written and removes the oldest ones beyond the
// number to keep. It removes only files this server wrote and noted: others in
// the folder may have been put there to push the real ones out.
func (a *Auto) prune(ctx context.Context, written string) {
	var files []string
	if v, _ := a.Store.Meta(ctx, metaFiles); v != "" {
		json.Unmarshal([]byte(v), &files)
	}
	files = append(files, written)
	keep := a.Config.Get().BackupKeep
	var kept []string
	for i, f := range files {
		if keep > 0 && i < len(files)-keep {
			if err := os.Remove(f); err == nil || errors.Is(err, os.ErrNotExist) {
				continue
			} else {
				a.Log.Warn("couldn't remove an old backup", "err", err)
			}
		}
		kept = append(kept, f)
	}
	b, _ := json.Marshal(kept)
	if err := a.Store.SetMeta(ctx, metaFiles, string(b)); err != nil {
		a.Log.Warn("couldn't note the backup's file", "err", err)
	}
}

// CheckSpace returns an error if a backup into dir ("" for a download) would
// leave a disk with less free space than the server keeps for itself. A backup
// needs room for a copy of the database beside it, and for the file.
func (a *Auto) CheckSpace(dir string) error {
	if a.DiskSpace == nil {
		return nil
	}
	var size uint64
	for _, suffix := range []string{"", "-wal"} {
		if st, err := os.Stat(a.Store.Path() + suffix); err == nil {
			size += uint64(st.Size())
		}
	}
	check := func(folder string, need uint64) error {
		avail, total, err := a.DiskSpace(folder)
		if err != nil {
			return nil // can't tell
		}
		if keep := min(uint64(a.Config.Get().MinFreeMiB)<<20, total/20); avail < need+keep {
			return fmt.Errorf("there isn't enough free space on the disk that holds %s", folder)
		}
		return nil
	}
	if dir == "" {
		return check(a.DataDir, size)
	}
	need := size
	da, dt, err1 := a.DiskSpace(a.DataDir)
	ba, bt, err2 := a.DiskSpace(dir)
	if err1 == nil && err2 == nil && da == ba && dt == bt {
		need = 2 * size // the same disk
	}
	if err := check(a.DataDir, need); err != nil {
		return err
	}
	return check(dir, need)
}

// FolderProblem says why the backup folder isn't safe, or "". It is empty
// while automatic backups are off or the folder doesn't exist yet.
func (a *Auto) FolderProblem() string {
	if a.Config.Get().BackupInterval == 0 {
		return ""
	}
	if err := datadir.Check(a.Dir()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err.Error()
	}
	return ""
}

// Loop runs automatic backups while ctx lasts.
func (a *Auto) Loop(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		c := a.Config.Get()
		if c.BackupInterval > 0 && a.HasPassphrase(ctx) {
			st := a.Status(ctx)
			due := st.Last.IsZero() || time.Since(st.Last) >= time.Duration(c.BackupInterval)*time.Hour
			if due {
				a.RunOnce(ctx)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Describe gives a one-line summary of the schedule.
func (a *Auto) Describe() string {
	c := a.Config.Get()
	if c.BackupInterval == 0 {
		return "off"
	}
	return fmt.Sprintf("every %d hours to %s, keeping %d", c.BackupInterval, a.Dir(), c.BackupKeep)
}
