// Package cryptoutil holds the server's small cryptographic helpers: Argon2id
// password hashes, random tokens and codes, SHA-256 lookups and AES-GCM sealing
// with keys derived from the server secret.
package cryptoutil

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

// Argon2Params are Argon2id parameters.
type Argon2Params struct {
	Memory     uint32 // KiB
	Iterations uint32
	Threads    uint8
}

var (
	// AuthKeyParams hash a client's authKey (spec 3.1).
	AuthKeyParams = Argon2Params{Memory: 19456, Iterations: 2, Threads: 1}
	// AdminParams hash the admin password; it is checked rarely, so it can cost more.
	AdminParams = Argon2Params{Memory: 65536, Iterations: 3, Threads: 1}
)

// Pool bounds the number of concurrent Argon2id computations, so a burst of
// sign-ins can't exhaust memory (each costs 19 to 64 MiB). Those that must wait
// queue, up to a limit; more are refused at once with ErrBusy.
type Pool struct {
	slots chan struct{}
	queue chan struct{}
}

func newPool(slots, queue int) *Pool {
	return &Pool{slots: make(chan struct{}, slots), queue: make(chan struct{}, slots+queue)}
}

// Anonymous sign-ins and account creations share one pool. Requests with a
// valid session (passphrase changes, account deletions), admin sign-ins and a
// signed-in admin have slots of their own, so a flood of sign-ins can't keep them out.
var (
	APIPool          = newPool(max(2, runtime.NumCPU()/2), 64)
	SessionPool      = newPool(1, 16)
	AdminPool        = newPool(1, 16)
	AdminSessionPool = newPool(1, 4)
)

// ErrBusy is returned when no Argon2id slot came free in time.
var ErrBusy = errors.New("server busy")

func (p *Pool) run(ctx context.Context, f func()) error {
	select {
	case p.queue <- struct{}{}:
	default:
		return ErrBusy
	}
	defer func() { <-p.queue }()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	select {
	case p.slots <- struct{}{}:
	case <-ctx.Done():
		return ErrBusy
	}
	defer func() { <-p.slots }()
	f()
	return nil
}

// HashPassword returns an encoded Argon2id hash ($argon2id$v=19$m=..,t=..,p=..$salt$hash).
func HashPassword(ctx context.Context, pool *Pool, secret []byte, p Argon2Params) (string, error) {
	salt := RandomBytes(16)
	var sum []byte
	if err := pool.run(ctx, func() { sum = argon2.IDKey(secret, salt, p.Iterations, p.Memory, p.Threads, 32) }); err != nil {
		return "", err
	}
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", p.Memory, p.Iterations, p.Threads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(sum)), nil
}

// dummyHash is checked against when there is no real hash, so failures take as long as successes.
var dummyHash = func() string {
	s := "$argon2id$v=19$m=19456,t=2,p=1$" + base64.RawStdEncoding.EncodeToString(make([]byte, 16)) + "$" +
		base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	return s
}()

// DummyHash returns a well-formed hash that matches nothing in practice, for timing equalisation.
func DummyHash(p Argon2Params) string {
	if p == AuthKeyParams {
		return dummyHash
	}
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", p.Memory, p.Iterations, p.Threads,
		base64.RawStdEncoding.EncodeToString(make([]byte, 16)), base64.RawStdEncoding.EncodeToString(make([]byte, 32)))
}

// VerifyPassword checks secret against an encoded hash in constant time.
func VerifyPassword(ctx context.Context, pool *Pool, encoded string, secret []byte) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false, errors.New("bad hash format")
	}
	var p Argon2Params
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return false, errors.New("bad hash params")
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return false, errors.New("bad hash params")
		}
		switch k {
		case "m":
			p.Memory = uint32(n)
		case "t":
			p.Iterations = uint32(n)
		case "p":
			p.Threads = uint8(n)
		}
	}
	if p.Memory < 8 || p.Memory > 1<<20 || p.Iterations < 1 || p.Iterations > 16 || p.Threads < 1 {
		return false, errors.New("bad hash params")
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false, errors.New("bad hash encoding")
	}
	var got []byte
	if err := pool.run(ctx, func() { got = argon2.IDKey(secret, salt, p.Iterations, p.Memory, p.Threads, uint32(len(want))) }); err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// RandomBytes returns n random bytes from the system generator.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported systems
	}
	return b
}

// NewToken returns a new 32-byte token, base64url without padding.
func NewToken() string { return base64.RawURLEncoding.EncodeToString(RandomBytes(32)) }

// SHA256 returns the SHA-256 of s.
func SHA256(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

// Equal compares in constant time.
func Equal(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// codeAlphabet has no easily confused characters (no 0/O, 1/I/L, U).
const codeAlphabet = "ABCDEFGHJKMNPQRSTVWXYZ23456789"

// NewCode returns a random code of groups×4 characters, groups joined by dashes.
// 4 groups carry about 78 bits.
func NewCode(groups int) string {
	var b strings.Builder
	for g := 0; g < groups; g++ {
		if g > 0 {
			b.WriteByte('-')
		}
		for i := 0; i < 4; i++ {
			b.WriteByte(codeAlphabet[randIntn(len(codeAlphabet))])
		}
	}
	return b.String()
}

func randIntn(n int) int {
	// Rejection sampling for a uniform choice.
	limit := 256 - 256%n
	for {
		b := RandomBytes(1)[0]
		if int(b) < limit {
			return int(b) % n
		}
	}
}

// NormaliseCode upper-cases a typed code and drops spaces and dashes, so the
// stored hash doesn't depend on how it was typed.
func NormaliseCode(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if r == '-' || r == ' ' || r == '\t' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Derive returns a 32-byte key for purpose from the server secret.
func Derive(serverSecret []byte, purpose string) []byte {
	k, err := hkdf.Key(sha256.New, serverSecret, nil, "saker-sync server "+purpose, 32)
	if err != nil {
		panic(err)
	}
	return k
}

// MAC returns HMAC-SHA256(key, msg).
func MAC(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// Seal encrypts plaintext with AES-256-GCM under key; the nonce is prepended.
func Seal(key, plaintext, aad []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, _ := cipher.NewGCM(block)
	nonce := RandomBytes(g.NonceSize())
	return g.Seal(nonce, nonce, plaintext, aad)
}

// Open reverses Seal.
func Open(key, sealed, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, _ := cipher.NewGCM(block)
	if len(sealed) < g.NonceSize()+g.Overhead() {
		return nil, errors.New("sealed data too short")
	}
	return g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], aad)
}
