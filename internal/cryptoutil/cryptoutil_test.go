package cryptoutil

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestPasswordHash(t *testing.T) {
	ctx := context.Background()
	h, err := HashPassword(ctx, APIPool, []byte("secret"), AuthKeyParams)
	if err != nil || !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("%s %v", h, err)
	}
	if ok, _ := VerifyPassword(ctx, APIPool, h, []byte("secret")); !ok {
		t.Fatal("right secret refused")
	}
	if ok, _ := VerifyPassword(ctx, APIPool, h, []byte("Secret")); ok {
		t.Fatal("wrong secret accepted")
	}
	if ok, err := VerifyPassword(ctx, APIPool, DummyHash(AuthKeyParams), []byte("")); ok || err != nil {
		t.Fatal("dummy hash")
	}
	if _, err := VerifyPassword(ctx, APIPool, "$argon2id$v=19$m=99999999,t=1,p=1$AA$AA", nil); err == nil {
		t.Fatal("absurd parameters accepted")
	}
}

func TestSeal(t *testing.T) {
	k := RandomBytes(32)
	s := Seal(k, []byte("hello"), []byte("aad"))
	if p, err := Open(k, s, []byte("aad")); err != nil || string(p) != "hello" {
		t.Fatal("open")
	}
	if _, err := Open(k, s, []byte("other")); err == nil {
		t.Fatal("wrong AAD accepted")
	}
	if bytes.Equal(Derive(k, "a"), Derive(k, "b")) {
		t.Fatal("derived keys equal")
	}
}

func TestCodes(t *testing.T) {
	c := NewCode(4)
	if len(c) != 19 || strings.Count(c, "-") != 3 || strings.ContainsAny(c, "01ILOU") {
		t.Fatal(c)
	}
	if NormaliseCode(strings.ToLower(c)) != strings.ReplaceAll(c, "-", "") {
		t.Fatal("normalise")
	}
	if len(NewToken()) != 43 {
		t.Fatal("token length")
	}
}
