// Package proof is version 2's sign-in proof (spec v2, section 7.3): what a
// client signs, how it is checked, and the challenges it answers.
package proof

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Purposes a proof can name.
const (
	Create     = "create"
	Session    = "session"
	Passphrase = "passphrase"
	Delete     = "delete"
	Upgrade    = "upgrade"
)

// Sizes in bytes.
const (
	PublicKeyBytes = 65
	SignatureBytes = 64
	SPKIBytes      = 32
	ChallengeBytes = 56
)

// ChallengeLifetime is how long a challenge can be answered.
const ChallengeLifetime = 2 * time.Minute

// Message is what a proof signs: each field after its length.
func Message(purpose, username, host string, spki, challenge, detail []byte) []byte {
	var out []byte
	for _, p := range [][]byte{[]byte("saker-sync v2 proof"), []byte(purpose), []byte(strings.ToLower(username)), []byte(host), spki, challenge, detail} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

var errAddress = errors.New("not a server address")

// Host is the host and port a proof names, from the server's https address.
func Host(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil {
		return "", errAddress
	}
	host, port := strings.ToLower(u.Hostname()), 443
	if u.Scheme != "https" || host == "" || u.User != nil {
		return "", errAddress
	}
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return "", errAddress
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return "", errAddress
		}
		if host = ip.String(); ip.Is6() {
			host = "[" + host + "]"
		}
	} else {
		for _, r := range host {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
				return "", errAddress
			}
		}
	}
	return host + ":" + strconv.Itoa(port), nil
}

// ParsePublicKey checks a 65-byte uncompressed P-256 point.
func ParsePublicKey(b []byte) (*ecdsa.PublicKey, error) {
	if len(b) != PublicKeyBytes {
		return nil, fmt.Errorf("a public key is %d bytes", PublicKeyBytes)
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), b)
}

// Verify checks a 64-byte r||s signature of message.
func Verify(public, message, signature []byte) bool {
	k, err := ParsePublicKey(public)
	if err != nil || len(signature) != SignatureBytes {
		return false
	}
	sum := sha256.Sum256(message)
	return ecdsa.Verify(k, sum[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
}

// Challenges gives out challenges and recognises them again without storing
// any, except the ones used, until they expire.
type Challenges struct {
	key []byte
	now func() time.Time

	mu   sync.Mutex
	used map[[ChallengeBytes]byte]int64 // expiry, in seconds since 1970
}

// NewChallenges derives the key from secret and some randomness of this run:
// a restart forgets which challenges were used, so it must end them all.
func NewChallenges(secret []byte, now func() time.Time) *Challenges {
	run := make([]byte, 32)
	rand.Read(run)
	m := hmac.New(sha256.New, secret)
	m.Write(run)
	return &Challenges{key: m.Sum(nil), now: now, used: map[[ChallengeBytes]byte]int64{}}
}

func (c *Challenges) mac(head []byte, username string) []byte {
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte("saker-sync v2 challenge"))
	m.Write(head)
	m.Write([]byte(strings.ToLower(username)))
	return m.Sum(nil)
}

// New returns a challenge for a username.
func (c *Challenges) New(username string) []byte {
	b := make([]byte, 24, ChallengeBytes)
	binary.BigEndian.PutUint64(b, uint64(c.now().Add(ChallengeLifetime).Unix()))
	rand.Read(b[8:])
	return append(b, c.mac(b, username)...)
}

// Valid reports whether a challenge is this server's, for this username, not
// expired and not used.
func (c *Challenges) Valid(challenge []byte, username string) bool {
	if len(challenge) != ChallengeBytes || !hmac.Equal(c.mac(challenge[:24], username), challenge[24:]) {
		return false
	}
	if int64(binary.BigEndian.Uint64(challenge)) <= c.now().Unix() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, used := c.used[[ChallengeBytes]byte(challenge)]
	return !used
}

// Use marks a valid challenge used. It returns false if another request has
// used it meanwhile, or it has expired: a used one is forgotten then.
func (c *Challenges) Use(challenge []byte) bool {
	now, expires := c.now().Unix(), int64(binary.BigEndian.Uint64(challenge))
	if expires <= now {
		return false
	}
	k := [ChallengeBytes]byte(challenge)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, used := c.used[k]; used {
		return false
	}
	for x, exp := range c.used {
		if exp <= now {
			delete(c.used, x)
		}
	}
	c.used[k] = expires
	return true
}
