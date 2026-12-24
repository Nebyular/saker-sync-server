package backup

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func writeTestBackup(t *testing.T, dbSize int) ([]byte, string) {
	t.Helper()
	data := t.TempDir()
	os.WriteFile(filepath.Join(data, SecretName), bytes.Repeat([]byte{7}, 32), 0o600)
	os.WriteFile(filepath.Join(data, ConfigName), []byte(`{"addr":":8443"}`), 0o600)
	db := bytes.Repeat([]byte("database page "), dbSize/14+1)[:dbSize]
	src := Source{DataDir: data, TempDir: data, Version: "test",
		Snapshot: func(_ context.Context, p string) error { return os.WriteFile(p, db, 0o600) }}
	key, err := NewKey("a long passphrase")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Write(context.Background(), &buf, src, key); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), string(db)
}

func TestRoundTrip(t *testing.T) {
	for _, size := range []int{0, 100, chunkSize - 600, chunkSize * 3} {
		b, db := writeTestBackup(t, size)
		if bytes.Contains(b, []byte("database page")) {
			t.Fatal("plaintext in backup")
		}
		dir := t.TempDir()
		if _, err := Extract(bytes.NewReader(b), "a long passphrase", dir); err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		got, _ := os.ReadFile(filepath.Join(dir, DBName))
		if string(got) != db {
			t.Fatalf("size %d: database differs", size)
		}
	}
}

func TestTampering(t *testing.T) {
	b, _ := writeTestBackup(t, chunkSize*2+10)
	if _, err := Extract(bytes.NewReader(b), "the wrong passphrase", t.TempDir()); err != ErrPassphrase {
		t.Fatalf("wrong passphrase: %v", err)
	}
	// Flip a byte in the body.
	c := bytes.Clone(b)
	c[len(c)-100] ^= 1
	if _, err := Extract(bytes.NewReader(c), "a long passphrase", t.TempDir()); err == nil {
		t.Fatal("tampered body accepted")
	}
	// Change the header (authenticated as AAD).
	c = bytes.Clone(b)
	hl := binary.BigEndian.Uint32(c[8:12])
	i := bytes.Index(c[12:12+hl], []byte(`"server":"test"`))
	c[12+i+11] = 'T'
	if _, err := Extract(bytes.NewReader(c), "a long passphrase", t.TempDir()); err == nil {
		t.Fatal("tampered header accepted")
	}
	// Truncate after a whole chunk.
	first := 12 + int(hl)
	n := binary.BigEndian.Uint32(b[first:])
	c = b[:first+4+int(n)]
	if _, err := Extract(bytes.NewReader(c), "a long passphrase", t.TempDir()); err == nil {
		t.Fatal("truncated backup accepted")
	}
	// Trailing data after the final chunk.
	if _, err := Extract(bytes.NewReader(append(bytes.Clone(b), 0, 0, 0, 0)), "a long passphrase", t.TempDir()); err == nil {
		t.Fatal("trailing data accepted")
	}
	// Not a backup.
	if _, err := Extract(bytes.NewReader([]byte("hello world, not a backup")), "a long passphrase", t.TempDir()); err == nil {
		t.Fatal("junk accepted")
	}
}

func TestShortPassphrase(t *testing.T) {
	if _, err := NewKey("too short"); err == nil {
		t.Fatal("short passphrase accepted")
	}
}
