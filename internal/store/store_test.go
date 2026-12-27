package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// A schema-1 database (no invite failure count, sizes without row overhead) is upgraded in place.
func TestMigrateFromSchema1(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "sync.db")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	id, dev, err := s.CreateAccount(ctx, 1, "alice", "h", KDF{Salt: make([]byte, 16), Memory: 65536, Iterations: 3},
		Bundle{Nonce: make([]byte, 12), Ciphertext: make([]byte, 16)}, nil,
		NewDevice{Name: "d", Platform: "macos", TokenHash: []byte("t"), Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutRecords(ctx, id, dev, []Record{{Space: "s", Collection: "c", ID: "x", Nonce: make([]byte, 12), Ciphertext: make([]byte, 16), Deleted: true}}, 1<<30, 0); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`UPDATE records SET size = 0`, `UPDATE accounts SET bytes = 0`, `ALTER TABLE invites DROP COLUMN fails`, `ALTER TABLE accounts DROP COLUMN version`,
		`UPDATE meta SET value = '1' WHERE key = 'schema'`} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	s.Close()
	s, err = Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if v, _ := s.Meta(ctx, "schema"); v != "3" {
		t.Fatalf("schema %s", v)
	}
	a, _ := s.AccountByID(ctx, id)
	if a.Bytes != RowOverhead+3+12+16 {
		t.Fatalf("bytes after migration: %d", a.Bytes)
	}
	if _, err := s.InviteFailed(ctx, []byte("h")); err != nil {
		t.Fatal("fails column missing:", err)
	}
	s.SetMeta(ctx, "schema", "99")
	s.Close()
	if _, err := Open(p); err == nil {
		t.Fatal("a newer schema was accepted")
	}
}
