// Package backup writes and restores encrypted backups: a consistent SQLite
// snapshot, the server secret, config.json and the self-signed TLS key in a tar archive, encrypted with
// AES-256-GCM in 64 KiB chunks under a key stretched from a passphrase with
// Argon2id.
//
// File layout:
//
//	"SKSYNCB1" | uint32 header length | header JSON | chunks
//	chunk = uint32 length | AES-GCM(key, nonce = prefix(7) || counter(4) || final(1), aad = header JSON)
//
// The counter stops reordering, the final flag stops truncation, and the header
// is authenticated by every chunk.
package backup

import (
	"archive/tar"
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
)

const (
	magic     = "SKSYNCB1"
	chunkSize = 64 << 10
	maxHeader = 4096
	// MinPassphrase is the shortest passphrase accepted for a backup.
	MinPassphrase = 12
)

// Files in a backup.
const (
	DBName     = "sync.db"
	SecretName = "secret.key"
	ConfigName = "config.json"
	// TLSKeyName is the self-signed certificate's key, kept so clients' pins
	// still match after a restore onto new hardware.
	TLSKeyName = "tls-key.pem"
)

func tlsKeyPath(dataDir string) string { return filepath.Join(dataDir, "tls", "key.pem") }

// KDF holds the Argon2id parameters stored in the header.
type KDF struct {
	Alg         string `json:"alg"`
	Salt        string `json:"salt"`
	Memory      uint32 `json:"memory"`
	Iterations  uint32 `json:"iterations"`
	Parallelism uint8  `json:"parallelism"`
}

type header struct {
	V           int       `json:"v"`
	Created     time.Time `json:"created"`
	Server      string    `json:"server"`
	KDF         KDF       `json:"kdf"`
	NoncePrefix string    `json:"noncePrefix"`
	Chunk       int       `json:"chunk"`
}

// Key is a stretched passphrase with its parameters.
type Key struct {
	KDF KDF
	key []byte
}

// Bytes returns the raw key, for storing it encrypted (automatic backups).
func (k Key) Bytes() []byte { return k.key }

// KeyFromBytes rebuilds a stored key.
func KeyFromBytes(kdf KDF, b []byte) Key { return Key{kdf, b} }

// NewKey stretches a passphrase with a new random salt.
func NewKey(passphrase string) (Key, error) {
	if len([]rune(passphrase)) < MinPassphrase {
		return Key{}, fmt.Errorf("the passphrase must be at least %d characters", MinPassphrase)
	}
	k := KDF{Alg: "argon2id", Salt: base64.StdEncoding.EncodeToString(cryptoutil.RandomBytes(16)), Memory: 65536, Iterations: 3, Parallelism: 1}
	return derive(passphrase, k)
}

func derive(passphrase string, k KDF) (Key, error) {
	salt, err := base64.StdEncoding.DecodeString(k.Salt)
	if err != nil || len(salt) < 16 || k.Alg != "argon2id" || k.Memory < 19456 || k.Memory > 1<<20 ||
		k.Iterations < 1 || k.Iterations > 16 || k.Parallelism < 1 {
		return Key{}, errors.New("unsupported backup key parameters")
	}
	return Key{k, argon2.IDKey([]byte(passphrase), salt, k.Iterations, k.Memory, k.Parallelism, 32)}, nil
}

// Source is what a backup contains.
type Source struct {
	Snapshot func(ctx context.Context, path string) error // writes a consistent database copy
	DataDir  string                                       // for secret.key and config.json
	TempDir  string
	Version  string
}

// Write writes an encrypted backup to w.
func Write(ctx context.Context, w io.Writer, src Source, key Key) error {
	tmp, err := os.MkdirTemp(src.TempDir, "backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	dbPath := filepath.Join(tmp, DBName)
	if err := src.Snapshot(ctx, dbPath); err != nil {
		return fmt.Errorf("database snapshot: %w", err)
	}
	h := header{V: 1, Created: time.Now().UTC(), Server: src.Version, KDF: key.KDF,
		NoncePrefix: base64.StdEncoding.EncodeToString(cryptoutil.RandomBytes(7)), Chunk: chunkSize}
	hb, _ := json.Marshal(h)
	bw := bufio.NewWriter(w)
	bw.WriteString(magic)
	binary.Write(bw, binary.BigEndian, uint32(len(hb)))
	bw.Write(hb)
	ew, err := newEncWriter(bw, key.key, hb, h.NoncePrefix)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(ew)
	add := func(name, path string, required bool) error {
		f, err := os.Open(path)
		if err != nil {
			if !required && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: st.Size(), ModTime: st.ModTime(), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err = io.Copy(tw, f)
		return err
	}
	if err := add(DBName, dbPath, true); err != nil {
		return err
	}
	if err := add(SecretName, filepath.Join(src.DataDir, SecretName), true); err != nil {
		return err
	}
	if err := add(ConfigName, filepath.Join(src.DataDir, ConfigName), false); err != nil {
		return err
	}
	if err := add(TLSKeyName, tlsKeyPath(src.DataDir), false); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := ew.Close(); err != nil {
		return err
	}
	return bw.Flush()
}

type encWriter struct {
	w       io.Writer
	aead    cipher.AEAD
	aad     []byte
	prefix  []byte
	counter uint32
	buf     []byte
}

func newEncWriter(w io.Writer, key, aad []byte, prefix string) (*encWriter, error) {
	p, err := base64.StdEncoding.DecodeString(prefix)
	if err != nil || len(p) != 7 {
		return nil, errors.New("bad nonce prefix")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, _ := cipher.NewGCM(block)
	return &encWriter{w: w, aead: g, aad: aad, prefix: p, buf: make([]byte, 0, chunkSize)}, nil
}

func nonce(prefix []byte, counter uint32, final bool) []byte {
	n := make([]byte, 12)
	copy(n, prefix)
	binary.BigEndian.PutUint32(n[7:11], counter)
	if final {
		n[11] = 1
	}
	return n
}

func (e *encWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		// A full chunk is written only once more data follows, so the last
		// chunk is always the one Close marks final.
		if len(e.buf) == chunkSize {
			if err := e.flush(false); err != nil {
				return 0, err
			}
		}
		n := min(chunkSize-len(e.buf), len(p))
		e.buf = append(e.buf, p[:n]...)
		p = p[n:]
	}
	return total, nil
}

func (e *encWriter) flush(final bool) error {
	if e.counter == ^uint32(0) {
		return errors.New("backup too large")
	}
	ct := e.aead.Seal(nil, nonce(e.prefix, e.counter, final), e.buf, e.aad)
	e.counter++
	e.buf = e.buf[:0]
	if err := binary.Write(e.w, binary.BigEndian, uint32(len(ct))); err != nil {
		return err
	}
	_, err := e.w.Write(ct)
	return err
}

// Close writes the final chunk (possibly empty).
func (e *encWriter) Close() error { return e.flush(true) }

type decReader struct {
	r       io.Reader
	aead    cipher.AEAD
	aad     []byte
	prefix  []byte
	counter uint32
	buf     []byte
	done    bool
}

// ErrPassphrase means the passphrase is wrong or the file was changed.
var ErrPassphrase = errors.New("wrong passphrase, or the backup is damaged")

func (d *decReader) Read(p []byte) (int, error) {
	for len(d.buf) == 0 {
		if d.done {
			return 0, io.EOF
		}
		var n uint32
		if err := binary.Read(d.r, binary.BigEndian, &n); err != nil {
			return 0, errors.New("the backup is truncated")
		}
		if n < 16 || n > chunkSize+16 {
			return 0, ErrPassphrase
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(d.r, ct); err != nil {
			return 0, errors.New("the backup is truncated")
		}
		// A chunk is final if it opens with the final flag.
		pt, err := d.aead.Open(nil, nonce(d.prefix, d.counter, false), ct, d.aad)
		if err != nil {
			pt, err = d.aead.Open(nil, nonce(d.prefix, d.counter, true), ct, d.aad)
			if err != nil {
				return 0, ErrPassphrase
			}
			d.done = true
		}
		d.counter++
		d.buf = pt
	}
	n := copy(p, d.buf)
	d.buf = d.buf[n:]
	return n, nil
}

// ReadHeader reads and parses the header, returning its bytes for the AAD.
func readHeader(r io.Reader) (header, []byte, error) {
	var h header
	m := make([]byte, len(magic))
	if _, err := io.ReadFull(r, m); err != nil || string(m) != magic {
		return h, nil, errors.New("this isn't a Saker Sync backup")
	}
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil || n == 0 || n > maxHeader {
		return h, nil, errors.New("the backup header is damaged")
	}
	hb := make([]byte, n)
	if _, err := io.ReadFull(r, hb); err != nil {
		return h, nil, errors.New("the backup header is damaged")
	}
	if err := json.Unmarshal(hb, &h); err != nil || h.V != 1 {
		return h, nil, errors.New("unsupported backup version")
	}
	return h, hb, nil
}

// Extract decrypts a backup into dir (which must exist and be empty), writing only
// the known file names. It returns the backup's creation time.
func Extract(r io.Reader, passphrase, dir string) (time.Time, error) {
	h, hb, err := readHeader(r)
	if err != nil {
		return time.Time{}, err
	}
	key, err := derive(passphrase, h.KDF)
	if err != nil {
		return time.Time{}, err
	}
	block, _ := aes.NewCipher(key.key)
	g, _ := cipher.NewGCM(block)
	p, err := base64.StdEncoding.DecodeString(h.NoncePrefix)
	if err != nil || len(p) != 7 {
		return time.Time{}, errors.New("the backup header is damaged")
	}
	dr := &decReader{r: r, aead: g, aad: hb, prefix: p}
	tr := tar.NewReader(dr)
	seen := map[string]bool{}
	for {
		th, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return time.Time{}, err
		}
		switch th.Name {
		case DBName, SecretName, ConfigName, TLSKeyName:
		default:
			return time.Time{}, fmt.Errorf("unexpected file %q in backup", th.Name)
		}
		if seen[th.Name] || th.Typeflag != tar.TypeReg {
			return time.Time{}, fmt.Errorf("unexpected entry %q in backup", th.Name)
		}
		seen[th.Name] = true
		f, err := os.OpenFile(filepath.Join(dir, th.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return time.Time{}, err
		}
		if _, err := io.Copy(f, tr); err != nil {
			f.Close()
			return time.Time{}, err
		}
		if err := f.Close(); err != nil {
			return time.Time{}, err
		}
	}
	// Drain to the authenticated end so truncation is detected.
	if _, err := io.Copy(io.Discard, dr); err != nil {
		return time.Time{}, err
	}
	if !dr.done {
		return time.Time{}, errors.New("the backup is truncated")
	}
	// Nothing may follow the final chunk.
	if _, err := io.ReadFull(r, make([]byte, 1)); !errors.Is(err, io.EOF) {
		return time.Time{}, errors.New("the backup has unexpected data after its end")
	}
	if !seen[DBName] || !seen[SecretName] {
		return time.Time{}, errors.New("the backup is missing the database or the server secret")
	}
	return h.Created, nil
}
