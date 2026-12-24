package totp

import (
	"bytes"
	"testing"
	"time"
)

// RFC 6238 appendix B.
func TestRFC6238Vectors(t *testing.T) {
	k1 := []byte("12345678901234567890")
	k256 := []byte("12345678901234567890123456789012")
	k512 := bytes.Repeat([]byte("1234567890"), 7)[:64]
	cases := []struct {
		t                int64
		sha1, s256, s512 string
	}{
		{59, "94287082", "46119246", "90693936"},
		{1111111109, "07081804", "68084774", "25091201"},
		{1111111111, "14050471", "67062674", "99943326"},
		{1234567890, "89005924", "91819424", "93441116"},
		{2000000000, "69279037", "90698825", "38618901"},
		{20000000000, "65353130", "77737706", "47863826"},
	}
	for _, c := range cases {
		step := uint64(c.t) / Step
		if got := HOTP(SHA1, k1, step, 8); got != c.sha1 {
			t.Errorf("SHA1 t=%d: got %s want %s", c.t, got, c.sha1)
		}
		if got := HOTP(SHA256, k256, step, 8); got != c.s256 {
			t.Errorf("SHA256 t=%d: got %s want %s", c.t, got, c.s256)
		}
		if got := HOTP(SHA512, k512, step, 8); got != c.s512 {
			t.Errorf("SHA512 t=%d: got %s want %s", c.t, got, c.s512)
		}
	}
}

func TestVerify(t *testing.T) {
	secret, _ := NewSecret()
	now := time.Unix(1_800_000_000, 0)
	code := Code(secret, now)
	step, ok := Verify(secret, code, now, 0)
	if !ok || step != StepAt(now) {
		t.Fatal("current code refused")
	}
	if _, ok := Verify(secret, code, now, step); ok {
		t.Fatal("replayed code accepted")
	}
	if _, ok := Verify(secret, Code(secret, now.Add(-30*time.Second)), now, 0); !ok {
		t.Fatal("previous step refused")
	}
	if _, ok := Verify(secret, Code(secret, now.Add(-90*time.Second)), now, 0); ok {
		t.Fatal("old code accepted")
	}
	if _, ok := Verify(secret, "12345", now, 0); ok {
		t.Fatal("short code accepted")
	}
	if _, ok := Verify(secret, "abcdef", now, 0); ok {
		t.Fatal("letters accepted")
	}
}

func TestURI(t *testing.T) {
	u := URI("Saker Sync", "admin", []byte("12345678901234567890"))
	want := "otpauth://totp/Saker%20Sync:admin?algorithm=SHA1&digits=6&issuer=Saker+Sync&period=30&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if u != want {
		t.Fatalf("got %s", u)
	}
}
