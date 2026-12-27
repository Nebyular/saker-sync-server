package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"math/big"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
	"github.com/Nebyular/saker-sync-server/internal/proof"
	"github.com/Nebyular/saker-sync-server/internal/store"
)

// signer is a client's signing key.
type signer struct{ k *ecdsa.PrivateKey }

func signerFrom(seed []byte) signer {
	h := sha512.Sum512(seed)
	h[0] &= 0x7f
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), h[:32])
	if err != nil {
		panic(err)
	}
	return signer{k}
}

func (s signer) public() []byte { b, _ := s.k.PublicKey.Bytes(); return b }

func (s signer) sign(msg []byte) []byte {
	sum := sha256.Sum256(msg)
	der, err := s.k.Sign(nil, sum[:], crypto.SHA256)
	if err != nil {
		panic(err)
	}
	var v struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &v); err != nil {
		panic(err)
	}
	out := make([]byte, 64)
	v.R.FillBytes(out[:32])
	v.S.FillBytes(out[32:])
	return out
}

func (e *env) spki() []byte {
	s := sha256.Sum256(e.srv.Certificate().RawSubjectPublicKeyInfo)
	return s[:]
}

func (e *env) host() string { return strings.TrimPrefix(e.srv.URL, "https://") }

func (e *env) challenge(username string) []byte {
	e.t.Helper()
	r := e.do("POST", "/v2/prelogin", "", map[string]any{"username": username})
	mustStatus(e.t, r, 200)
	c, err := base64.StdEncoding.DecodeString(r.JSON(e.t)["challenge"].(string))
	if err != nil || len(c) != 56 {
		e.t.Fatalf("challenge: %d bytes, %v", len(c), err)
	}
	return c
}

func proofBody(s signer, purpose, username, host string, spki, challenge, detail []byte) map[string]any {
	return map[string]any{"challenge": b64(challenge), "host": host, "spki": b64(spki),
		"signature": b64(s.sign(proof.Message(purpose, username, host, spki, challenge, detail)))}
}

func (e *env) proof(s signer, purpose, username string, detail []byte) map[string]any {
	e.t.Helper()
	return proofBody(s, purpose, username, e.host(), e.spki(), e.challenge(username), detail)
}

// addCreateProof turns newAccountBody's authKey into a key pair and a proof.
func (e *env) addCreateProof(m map[string]any) {
	seed, _ := base64.StdEncoding.DecodeString(m["authKey"].(string))
	delete(m, "authKey")
	s, name := signerFrom(seed), m["username"].(string)
	m["publicKey"] = b64(s.public())
	r := e.do("POST", "/v2/prelogin", "", map[string]any{"username": name})
	c := randBytes(56)
	if r.Status == 200 {
		c, _ = base64.StdEncoding.DecodeString(r.JSON(e.t)["challenge"].(string))
	}
	m["proof"] = proofBody(s, proof.Create, name, e.host(), e.spki(), c, s.public())
}

func (e *env) registerV2(username string) account {
	e.t.Helper()
	key := randBytes(32)
	r := e.do("POST", "/v2/accounts", "", newAccountBody(username, e.invite(), key))
	mustStatus(e.t, r, 201)
	m := r.JSON(e.t)
	return account{username, key, m["token"].(string), m["device"].(string)}
}

func (e *env) signInV2(a account) resp {
	e.t.Helper()
	return e.do("POST", "/v2/sessions", "", map[string]any{"username": a.Username, "deviceName": "PC", "platform": "windows",
		"proof": e.proof(signerFrom(a.AuthKey), proof.Session, a.Username, nil)})
}

func newKDF() map[string]any {
	return map[string]any{"salt": b64(randBytes(16)), "memory": 65536, "iterations": 3}
}

func newBundle(rev int) map[string]any {
	return map[string]any{"nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(64)), "revision": rev}
}

func TestV2SignIn(t *testing.T) {
	e := newEnv(t)
	e.app.Limits.SignInIP = newLooseLimiter()
	a := e.registerV2("alice")
	if got := fmt.Sprint(e.do("GET", "/v1/info", "", nil).JSON(t)["protocol"]); got != "[2]" {
		t.Fatalf("protocol %s", got)
	}
	r := e.signInV2(a)
	mustStatus(t, r, 200)
	tok := r.JSON(t)["token"].(string)
	mustStatus(t, e.do("GET", "/v2/bundle", tok, nil), 200)
	mustStatus(t, e.do("GET", "/v1/bundle", tok, nil), 403) // a token works only under its account's version
	mustStatus(t, e.do("POST", "/v2/account/upgrade", tok, map[string]any{}), 403)

	s := signerFrom(a.AuthKey)
	try := func(p map[string]any) resp {
		return e.do("POST", "/v2/sessions", "", map[string]any{"username": "alice", "deviceName": "PC", "platform": "windows", "proof": p})
	}
	want := func(name string, r resp, status int, code string) {
		t.Helper()
		if r.Status != status || errCode(t, r) != code {
			t.Fatalf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	// A proof can be used once.
	p := e.proof(s, proof.Session, "alice", nil)
	mustStatus(t, try(p), 200)
	want("replay", try(p), 409, "challenge")
	// Another server's key, as when a proof is passed on.
	want("other server", try(proofBody(s, proof.Session, "alice", e.host(), randBytes(32), e.challenge("alice"), nil)), 421, "wrong-address")
	// The host isn't checked when the server handles TLS, but it is signed.
	c := e.challenge("alice")
	mustStatus(t, try(proofBody(s, proof.Session, "alice", "nas.local:8443", e.spki(), c, nil)), 200)
	p = e.proof(s, proof.Session, "alice", nil)
	p["host"] = "other.example:443"
	want("changed host", try(p), 401, "unauthorised")
	// Challenges: another username's, a made-up one, an expired one.
	want("other username", try(proofBody(s, proof.Session, "alice", e.host(), e.spki(), e.challenge("bob"), nil)), 409, "challenge")
	want("made up", try(proofBody(s, proof.Session, "alice", e.host(), e.spki(), randBytes(56), nil)), 409, "challenge")
	p = e.proof(s, proof.Session, "alice", nil)
	e.clock.Advance(proof.ChallengeLifetime)
	want("expired", try(p), 409, "challenge")
	// Another purpose, another key.
	want("purpose", try(e.proof(s, proof.Delete, "alice", nil)), 401, "unauthorised")
	want("key", try(e.proof(signerFrom(randBytes(32)), proof.Session, "alice", nil)), 401, "unauthorised")
	// The username's case doesn't matter.
	up := a
	up.Username = "ALICE"
	mustStatus(t, e.signInV2(up), 200)
}

func TestV2ConcurrentReplay(t *testing.T) {
	e := newEnv(t)
	e.app.Limits.SignInIP = newLooseLimiter()
	a := e.registerV2("alice")
	p := e.proof(signerFrom(a.AuthKey), proof.Session, "alice", nil)
	var wg sync.WaitGroup
	got := make([]int, 8)
	for i := range got {
		wg.Go(func() {
			got[i] = e.do("POST", "/v2/sessions", "", map[string]any{"username": "alice", "proof": p}).Status
		})
	}
	wg.Wait()
	n := 0
	for _, s := range got {
		if s == 200 {
			n++
		} else if s != 409 {
			t.Fatalf("statuses %v", got)
		}
	}
	if n != 1 {
		t.Fatalf("%d sign-ins with one proof: %v", n, got)
	}
}

// Unknown usernames, and accounts of the other version, look the same.
func TestV2UsernamesHidden(t *testing.T) {
	e := newEnv(t)
	e.app.Limits.SignInIP, e.app.Limits.PreloginIP = newLooseLimiter(), newLooseLimiter()
	e.register("old")
	e.registerV2("new")
	kdf := func(v, name string) map[string]any {
		r := e.do("POST", "/"+v+"/prelogin", "", map[string]any{"username": name})
		mustStatus(t, r, 200)
		return r.JSON(t)["kdf"].(map[string]any)
	}
	for _, name := range []string{"old", "new", "nobody"} {
		one, two := kdf("v1", name), kdf("v2", name)
		if one["salt"] == two["salt"] {
			t.Errorf("%s: the same salt from both versions", name)
		}
		if fmt.Sprint(one) != fmt.Sprint(kdf("v1", strings.ToUpper(name))) || fmt.Sprint(two) != fmt.Sprint(kdf("v2", strings.ToUpper(name))) {
			t.Errorf("%s: parameters aren't stable", name)
		}
	}
	var bodies []string
	for _, name := range []string{"old", "new", "nobody"} {
		r := e.do("POST", "/v2/sessions", "", map[string]any{"username": name, "proof": e.proof(signerFrom(randBytes(32)), proof.Session, name, nil)})
		mustStatus(t, r, 401)
		bodies = append(bodies, string(r.Body))
		r = e.do("POST", "/v1/sessions", "", map[string]any{"username": name, "authKey": b64(randBytes(32))})
		mustStatus(t, r, 401)
		bodies = append(bodies, string(r.Body))
	}
	for _, b := range bodies {
		if b != bodies[0] {
			t.Fatalf("answers differ: %v", bodies)
		}
	}
}

// Both versions share the lockout counts; a 421 or 409 doesn't count.
func TestV2Lockout(t *testing.T) {
	e := newEnv(t)
	e.app.Limits.SignInIP, e.app.Limits.PreloginIP = newLooseLimiter(), newLooseLimiter()
	a := e.registerV2("alice")
	for range 12 {
		mustStatus(t, e.do("POST", "/v2/sessions", "", map[string]any{"username": "alice",
			"proof": proofBody(signerFrom(a.AuthKey), proof.Session, "alice", e.host(), randBytes(32), randBytes(56), nil)}), 421)
		mustStatus(t, e.do("POST", "/v2/sessions", "", map[string]any{"username": "alice",
			"proof": proofBody(signerFrom(a.AuthKey), proof.Session, "alice", e.host(), e.spki(), randBytes(56), nil)}), 409)
	}
	mustStatus(t, e.signInV2(a), 200)
	wrong := a
	wrong.AuthKey = randBytes(32)
	for range 5 {
		mustStatus(t, e.signInV2(wrong), 401)
		mustStatus(t, e.do("POST", "/v1/sessions", "", map[string]any{"username": "alice", "authKey": b64(randBytes(32))}), 401)
	}
	mustStatus(t, e.signInV2(a), 429)
}

func TestV2Create(t *testing.T) {
	e := newEnv(t)
	e.app.Limits.AccountsIP = newLooseLimiter()
	// New version 1 accounts are refused.
	v1 := newAccountBody("old", e.invite(), randBytes(32))
	mustStatus(t, e.do("POST", "/v1/accounts", "", v1), 403)

	inv, seed := e.invite(), randBytes(32)
	s := signerFrom(seed)
	body := func(p map[string]any) map[string]any {
		return map[string]any{"username": "alice", "invite": inv, "publicKey": b64(s.public()), "kdf": newKDF(), "bundle": newBundle(0), "proof": p}
	}
	bad := body(e.proof(s, proof.Create, "alice", s.public()))
	bad["publicKey"] = b64(append([]byte{4}, randBytes(64)...))
	mustStatus(t, e.do("POST", "/v2/accounts", "", bad), 400) // not a point on the curve
	for range store.MaxInviteFailures + 1 {                   // none of these counts against the invite
		mustStatus(t, e.do("POST", "/v2/accounts", "", body(proofBody(s, proof.Create, "alice", e.host(), randBytes(32), e.challenge("alice"), s.public()))), 421)
		mustStatus(t, e.do("POST", "/v2/accounts", "", body(proofBody(s, proof.Create, "alice", e.host(), e.spki(), randBytes(56), s.public()))), 409)
	}
	// The proof covers the public key.
	mustStatus(t, e.do("POST", "/v2/accounts", "", body(e.proof(s, proof.Create, "alice", signerFrom(randBytes(32)).public()))), 401)
	mustStatus(t, e.do("POST", "/v2/accounts", "", body(e.proof(s, proof.Create, "alice", s.public()))), 201)
	mustStatus(t, e.signInV2(account{Username: "alice", AuthKey: seed}), 200)
}

func TestV2PassphraseAndDelete(t *testing.T) {
	e := newEnv(t)
	a := e.registerV2("alice")
	r := e.signInV2(a)
	mustStatus(t, r, 200)
	other := r.JSON(t)["token"].(string)
	s, next := signerFrom(a.AuthKey), randBytes(32)
	n := signerFrom(next)
	change := func(rev int, p map[string]any) resp {
		return e.do("POST", "/v2/account/passphrase", a.Token, map[string]any{"publicKey": b64(n.public()), "kdf": newKDF(), "bundle": newBundle(rev), "proof": p})
	}
	mustStatus(t, change(0, e.proof(s, proof.Passphrase, "alice", n.public())), 400) // the revision is required
	mustStatus(t, change(2, e.proof(s, proof.Passphrase, "alice", s.public())), 401) // the proof covers the new key
	mustStatus(t, change(2, e.proof(n, proof.Passphrase, "alice", n.public())), 401) // signed with the new key
	mustStatus(t, change(5, e.proof(s, proof.Passphrase, "alice", n.public())), 409) // a wrong revision
	mustStatus(t, change(2, e.proof(s, proof.Passphrase, "alice", n.public())), 200)
	mustStatus(t, e.do("GET", "/v2/bundle", other, nil), 401) // other devices are signed out
	mustStatus(t, e.do("GET", "/v2/bundle", a.Token, nil), 200)
	mustStatus(t, e.signInV2(a), 401)
	a.AuthKey = next
	mustStatus(t, e.signInV2(a), 200)
	mustStatus(t, e.do("DELETE", "/v2/account", a.Token, map[string]any{"proof": e.proof(s, proof.Delete, "alice", nil)}), 401)
	mustStatus(t, e.do("DELETE", "/v2/account", a.Token, map[string]any{"proof": e.proof(n, proof.Delete, "alice", nil)}), 204)
	mustStatus(t, e.do("GET", "/v2/bundle", a.Token, nil), 401)
}

func TestV2Upgrade(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	other := e.signIn(a, "Old PC")
	mustStatus(t, e.do("POST", "/v1/records", a.Token, map[string]any{"records": []any{rec("s1", "settings", "x", 40)}}), 200)
	if got := fmt.Sprint(e.do("GET", "/v1/info", "", nil).JSON(t)["protocol"]); got != "[1 2]" {
		t.Fatalf("protocol %s", got)
	}
	next := randBytes(32)
	n := signerFrom(next)
	with := func(key []byte, rev int, p map[string]any) resp {
		return e.do("POST", "/v2/account/upgrade", a.Token, map[string]any{"authKey": b64(key), "publicKey": b64(n.public()), "kdf": newKDF(), "bundle": newBundle(rev), "proof": p})
	}
	up := func(key []byte, rev int) resp { return with(key, rev, e.proof(n, proof.Upgrade, "alice", n.public())) }
	mustStatus(t, up(randBytes(32), 2), 401)
	// Nothing moves over a connection on which nobody could sign in afterwards, or without the new key.
	mustStatus(t, with(a.AuthKey, 2, nil), 400)
	mustStatus(t, with(a.AuthKey, 2, proofBody(n, proof.Upgrade, "alice", e.host(), randBytes(32), e.challenge("alice"), n.public())), 421)
	mustStatus(t, with(a.AuthKey, 2, e.proof(signerFrom(randBytes(32)), proof.Upgrade, "alice", n.public())), 400)
	mustStatus(t, with(a.AuthKey, 2, e.proof(n, proof.Passphrase, "alice", n.public())), 400)
	mustStatus(t, e.do("GET", "/v1/bundle", a.Token, nil), 200)
	mustStatus(t, up(a.AuthKey, 3), 409)
	r := up(a.AuthKey, 2)
	mustStatus(t, r, 200)
	if num(r.JSON(t)["revision"]) != 2 {
		t.Fatalf("revision: %s", r.Body)
	}
	mustStatus(t, up(a.AuthKey, 3), 403)        // already moved
	r = e.do("GET", "/v1/bundle", a.Token, nil) // version 1 no longer works
	if mustStatus(t, r, 403); errCode(t, r) != "wrong-version" {
		t.Fatalf("after the move: %s", r.Body)
	}
	mustStatus(t, e.do("GET", "/v1/bundle", other.Token, nil), 401) // the other device is signed out
	mustStatus(t, e.do("POST", "/v1/sessions", "", map[string]any{"username": "alice", "authKey": b64(a.AuthKey)}), 401)
	r = e.do("GET", "/v2/records?since=0", a.Token, nil) // this device goes on, with its records
	mustStatus(t, r, 200)
	if len(r.JSON(t)["records"].([]any)) != 1 {
		t.Fatalf("records: %s", r.Body)
	}
	mustStatus(t, e.signInV2(account{Username: "alice", AuthKey: next}), 200)
	if got := fmt.Sprint(e.do("GET", "/v1/info", "", nil).JSON(t)["protocol"]); got != "[2]" {
		t.Fatalf("protocol %s", got)
	}
}

func TestV2IfCursorZero(t *testing.T) {
	e := newEnv(t)
	post := func(v, token string, ifCursor any) int64 {
		x := rec("s1", "settings", "x", 40)
		if ifCursor != nil {
			x["ifCursor"] = ifCursor
		}
		r := e.do("POST", "/"+v+"/records", token, map[string]any{"records": []any{x}, "bundleRevision": 1})
		mustStatus(t, r, 200)
		return num(r.JSON(t)["cursor"])
	}
	two, one := e.registerV2("two").Token, e.register("one").Token
	if a, b, c := post("v2", two, 0), post("v2", two, 0), post("v2", two, nil); a != 1 || b != 1 || c != 2 {
		t.Fatalf("version 2: cursors %d %d %d", a, b, c)
	}
	// A tombstone counts as a record.
	d := tomb("s1", "settings", "gone")
	mustStatus(t, e.do("POST", "/v2/records", two, map[string]any{"records": []any{d}, "bundleRevision": 1}), 200)
	d2 := rec("s1", "settings", "gone", 40)
	d2["ifCursor"] = 0
	if r := e.do("POST", "/v2/records", two, map[string]any{"records": []any{d2}, "bundleRevision": 1}); num(r.JSON(t)["cursor"]) != 3 {
		t.Fatalf("replaced a tombstone: %s", r.Body)
	}
	if a, b := post("v1", one, 0), post("v1", one, 0); a != 1 || b != 2 {
		t.Fatalf("version 1: cursors %d %d", a, b)
	}
}

// Behind a reverse proxy only the addresses the admin entered count.
func TestV2ProxyAddress(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.TLS, c.TrustedProxies = config.TLSProxy, []string{"127.0.0.1"} })
	e.xff = "192.168.1.50"
	info := func() string { return fmt.Sprint(e.do("GET", "/v1/info", "", nil).JSON(t)["protocol"]) }
	if got := info(); got != "[1]" {
		t.Fatalf("protocol without an address: %s", got)
	}
	s := signerFrom(randBytes(32))
	create := func(host string) resp {
		return e.do("POST", "/v2/accounts", "", map[string]any{"username": "alice", "invite": e.invite(), "publicKey": b64(s.public()), "kdf": newKDF(), "bundle": newBundle(0),
			"proof": proofBody(s, proof.Create, "alice", host, randBytes(32), e.challenge("alice"), s.public())}, "Host", "evil.example")
	}
	mustStatus(t, create("sync.example.com:443"), 421)
	if err := e.app.Config.Update(func(c *config.Config) { c.Addresses = []string{"https://Sync.example.com/", "nas.local:8443"} }); err != nil {
		t.Fatal(err)
	}
	if got := info(); got != "[2]" {
		t.Fatalf("protocol: %s", got)
	}
	mustStatus(t, create("evil.example:443"), 421)
	mustStatus(t, create("sync.example.com:443"), 201)
	for _, bad := range []string{"http://x.example", "bücher.example", "https://user@x.example", "https://x.example:99999", "a b"} {
		if err := e.app.Config.Update(func(c *config.Config) { c.Addresses = []string{bad} }); err == nil {
			t.Errorf("accepted the address %q", bad)
		}
	}
}

// A database from 0.1.0 (schema 2) opens with its accounts on version 1, and a newer one is refused.
func TestV2Migration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	tok := cryptoutil.SHA256("t")
	if _, _, err := st.CreateAccount(context.Background(), 1, "alice", "hash", store.KDF{Salt: randBytes(16), Memory: 65536, Iterations: 3},
		store.Bundle{Nonce: randBytes(12), Ciphertext: randBytes(32)}, nil, store.NewDevice{Name: "Mac", Platform: "macos", TokenHash: tok, Expires: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	exec := func(q string) {
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`ALTER TABLE accounts DROP COLUMN version; UPDATE meta SET value = '2' WHERE key = 'schema'`)
	st, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	se, err := st.SessionByToken(context.Background(), tok)
	if err != nil || se.Version != 1 {
		t.Fatalf("after the upgrade: %+v %v", se, err)
	}
	st.Close()
	exec(`UPDATE meta SET value = '4' WHERE key = 'schema'`)
	if st, err := store.Open(path); err == nil {
		st.Close()
		t.Fatal("opened a newer database")
	}
}
