// Package totp implements time-based one-time passwords (RFC 6238, with the
// HOTP algorithm of RFC 4226), SHA-1, 6 digits and a 30-second step, which is
// what authenticator apps expect.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"net/url"
	"strings"
	"time"
)

const (
	// Step is the time step in seconds.
	Step = 30
	// Digits is the number of digits in a code.
	Digits = 6
	// SecretBytes is the length of a new secret (160 bits, as RFC 4226 recommends).
	SecretBytes = 20
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a new random secret.
func NewSecret() ([]byte, error) {
	s := make([]byte, SecretBytes)
	if _, err := rand.Read(s); err != nil {
		return nil, err
	}
	return s, nil
}

// EncodeSecret returns the secret in base32 without padding, as typed into an authenticator.
func EncodeSecret(secret []byte) string { return b32.EncodeToString(secret) }

// GroupedSecret returns the base32 secret in groups of four for reading aloud or typing.
func GroupedSecret(secret []byte) string {
	s := EncodeSecret(secret)
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// URI returns the otpauth:// URI for QR codes.
func URI(issuer, account string, secret []byte) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	v := url.Values{}
	v.Set("secret", EncodeSecret(secret))
	v.Set("issuer", issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", fmt.Sprint(Digits))
	v.Set("period", fmt.Sprint(Step))
	return "otpauth://totp/" + label + "?" + v.Encode()
}

// HOTP computes an RFC 4226 code with the given hash and number of digits.
func HOTP(newHash func() hash.Hash, key []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(newHash, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[off])&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, bin%mod)
}

// Hash functions for RFC 6238 test vectors.
var (
	SHA1   = sha1.New
	SHA256 = sha256.New
	SHA512 = sha512.New
)

// StepAt returns the time step for t.
func StepAt(t time.Time) uint64 { return uint64(t.Unix()) / Step }

// Code returns the 6-digit code for t.
func Code(secret []byte, t time.Time) string { return HOTP(sha1.New, secret, StepAt(t), Digits) }

// Verify checks code against the steps around now (one step either side, for clock drift).
// It refuses any step at or before lastStep, so a code can't be used twice.
// On success it returns the matched step, which the caller must store as the new lastStep.
func Verify(secret []byte, code string, now time.Time, lastStep uint64) (uint64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != Digits {
		return 0, false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	cur := StepAt(now)
	var matched uint64
	ok := 0
	// Check every candidate so timing doesn't depend on which one matched.
	for _, s := range []uint64{cur - 1, cur, cur + 1} {
		want := HOTP(sha1.New, secret, s, Digits)
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && s > lastStep {
			matched = s
			ok = 1
		}
	}
	return matched, ok == 1
}
