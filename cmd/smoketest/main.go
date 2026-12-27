// Command smoketest drives a freshly started Saker Sync Server end to end, as
// its owner and two client devices would: setup code, admin with TOTP, first
// invite, account, sign-in, key bundle, encrypted records and change events.
// It is a developer tool; it pins the server's self-signed certificate from the
// data folder and works only on a server that hasn't been set up.
//
//	go run ./cmd/smoketest -url https://127.0.0.1:18443 -data DIR -code XXXX-XXXX-XXXX-XXXX
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/proof"
	"github.com/Nebyular/saker-sync-server/internal/totp"
	"github.com/Nebyular/saker-sync-server/internal/vectors"
)

var (
	base   string
	client *http.Client
)

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}

func step(format string, a ...any) { fmt.Printf("ok  "+format+"\n", a...) }

func page(r *http.Response) string {
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b)
}

func form(path string, v url.Values) (*http.Response, error) {
	req, _ := http.NewRequest("POST", base+path, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", base)
	return client.Do(req)
}

func api(method, path, token string, body any) (int, map[string]any, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, base+path, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Saker/0.0 (smoketest)")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	sum := sha256.Sum256(res.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	presented = sum[:]
	var m map[string]any
	b, _ := io.ReadAll(res.Body)
	if len(b) > 0 && b[0] == '{' {
		json.Unmarshal(b, &m)
	}
	return res.StatusCode, m, nil
}

// presented is the SHA-256 of the public key the server presented last.
var presented []byte

// prove answers a new challenge, as a client does.
func prove(k *ecdsa.PrivateKey, purpose, username string, detail []byte) map[string]any {
	st, m, err := api("POST", "/v2/prelogin", "", map[string]any{"username": username})
	check(err)
	want(st, 200, m, "prelogin")
	c, _ := base64.StdEncoding.DecodeString(m["challenge"].(string))
	host, err := proof.Host(base)
	check(err)
	sig, err := vectors.SignProof(k, proof.Message(purpose, username, host, presented, c, detail))
	check(err)
	return map[string]any{"challenge": b64(c), "host": host, "spki": b64(presented), "signature": b64(sig)}
}

func want(code, wantCode int, m map[string]any, what string) {
	if code != wantCode {
		check(fmt.Errorf("%s: status %d, want %d: %v", what, code, wantCode, m))
	}
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

var b64 = base64.StdEncoding.EncodeToString

func find(re, s, what string) string {
	m := regexp.MustCompile(re).FindStringSubmatch(s)
	if m == nil {
		check(fmt.Errorf("%s not found in page", what))
	}
	return m[1]
}

func main() {
	flag.StringVar(&base, "url", "https://127.0.0.1:8443", "server address")
	data := flag.String("data", "", "the server's data folder (for its certificate)")
	code := flag.String("code", "", "the setup code from the log")
	flag.Parse()

	pemBytes, err := os.ReadFile(filepath.Join(*data, "tls", "cert.pem"))
	check(err)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemBytes)
	jar, _ := cookiejar.New(nil)
	client = &http.Client{Jar: jar, Timeout: 30 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// ---- owner: setup web app
	r, err := client.Get(base + "/admin")
	check(err)
	if r.StatusCode != 303 || r.Header.Get("Location") != "/admin/setup" {
		check(fmt.Errorf("before setup /admin should lead to setup, got %d", r.StatusCode))
	}
	page(r)
	r, err = client.Get(base + "/admin/setup")
	check(err)
	csrf := find(`name="csrf" value="([0-9a-f]+)"`, page(r), "CSRF token")
	r, err = form("/admin/setup/code", url.Values{"csrf": {csrf}, "code": {"WRNG-WRNG-WRNG-WRNG"}})
	check(err)
	if !strings.Contains(page(r), "setup code is wrong") {
		check(errors.New("a wrong setup code wasn't refused"))
	}
	step("a wrong setup code is refused")
	r, err = form("/admin/setup/code", url.Values{"csrf": {csrf}, "code": {*code}})
	check(err)
	page(r)
	r, err = client.Get(base + "/admin/setup")
	check(err)
	p := page(r)
	secretText := find(`<code class="secret" data-copy>([A-Z2-7 ]+)</code>`, p, "TOTP secret")
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(secretText, " ", ""))
	check(err)
	step("setup code accepted; authenticator QR code and key shown")
	pass := "smoke test admin password"
	r, err = form("/admin/setup/admin", url.Values{"csrf": {find(`name="csrf" value="([0-9a-f]+)"`, p, "CSRF")}, "username": {"owner"},
		"password": {pass}, "confirm": {pass}, "code": {totp.Code(secret, time.Now())}})
	check(err)
	p = page(r)
	codes := regexp.MustCompile(`<li><code>([A-Z0-9-]{19})</code></li>`).FindAllStringSubmatch(p, -1)
	if r.StatusCode != 200 || len(codes) != 10 {
		check(fmt.Errorf("admin creation: %d, %d recovery codes", r.StatusCode, len(codes)))
	}
	step("admin created with TOTP; 10 recovery codes shown")
	r, err = client.Get(base + "/admin/setup/access")
	check(err)
	csrf = find(`name="csrf" value="([0-9a-f]+)"`, page(r), "CSRF")
	r, err = form("/admin/setup/access", url.Values{"csrf": {csrf}, "tls": {"self-signed"}})
	check(err)
	page(r)
	r, err = form("/admin/setup/invite", url.Values{"csrf": {csrf}, "note": {"Smoke test Mac"}, "days": {"1"}})
	check(err)
	p = page(r)
	invite := find(`<code class="big" data-copy>([A-Z0-9-]{19})</code>`, p, "invite code")
	if !strings.Contains(p, `<svg class="qr"`) {
		check(errors.New("no QR code on the invite page"))
	}
	step("connection chosen (self-signed); first invite %s… created with a QR code", invite[:4])
	r, err = client.Get(base + "/admin")
	check(err)
	if r.StatusCode != 200 || !strings.Contains(page(r), "Server address") {
		check(errors.New("overview not shown"))
	}
	step("admin overview loads")

	// ---- device 1: create the account, as a client would
	passphrase := "a long sync passphrase for the smoke test"
	salt := random(16)
	masterKey, signingKey, err := vectors.DeriveKeysV2("smoke", passphrase, salt, 65536, 3)
	check(err)
	space := "8b0e3f5a-6c1d-4e2b-9a7f-0c1d2e3f4a5b"
	dataKey, idKey := random(32), random(32)
	bundleAt := func(rev int) []byte {
		b, _ := json.Marshal(map[string]any{"v": 2, "revision": rev, "spaces": map[string]any{space: map[string]string{"dataKey": b64(dataKey), "idKey": b64(idKey)}}})
		return b
	}
	bundle := bundleAt(1)
	bn := random(12)
	public, err := signingKey.PublicKey.Bytes()
	check(err)
	st, m, err := api("POST", "/v2/accounts", "", map[string]any{"username": "smoke", "invite": invite, "publicKey": b64(public),
		"proof":      prove(signingKey, proof.Create, "smoke", public),
		"kdf":        map[string]any{"salt": b64(salt), "memory": 65536, "iterations": 3},
		"bundle":     map[string]any{"nonce": b64(bn), "ciphertext": b64(vectors.Seal(masterKey, bn, []byte("saker-sync v2 bundle"), bundle))},
		"deviceName": "Smoke Mac", "platform": "macos"})
	check(err)
	want(st, 201, m, "create account")
	tokenA := m["token"].(string)
	step("account created with the invite (device %s)", m["device"])
	st, m, _ = api("POST", "/v2/accounts", "", map[string]any{"username": "smoke2", "invite": invite, "publicKey": b64(public), "proof": prove(signingKey, proof.Create, "smoke2", public),
		"kdf": map[string]any{"salt": b64(salt), "memory": 65536, "iterations": 3}, "bundle": map[string]any{"nonce": b64(bn), "ciphertext": b64(random(32))}})
	want(st, 403, m, "reusing the invite")
	step("the invite can't be used twice")

	// ---- device 2: prelogin and sign in from the passphrase alone
	st, m, err = api("POST", "/v2/prelogin", "", map[string]any{"username": "smoke"})
	check(err)
	want(st, 200, m, "prelogin")
	kdf := m["kdf"].(map[string]any)
	salt2, _ := base64.StdEncoding.DecodeString(kdf["salt"].(string))
	master2, signing2, err := vectors.DeriveKeysV2("smoke", passphrase, salt2, uint32(kdf["memory"].(float64)), uint32(kdf["iterations"].(float64)))
	check(err)
	_, wrong, err := vectors.DeriveKeysV2("smoke", "another passphrase", salt2, 65536, 3)
	check(err)
	st, m, _ = api("POST", "/v2/sessions", "", map[string]any{"username": "smoke", "proof": prove(wrong, proof.Session, "smoke", nil), "deviceName": "Bad", "platform": "windows"})
	want(st, 401, m, "wrong passphrase")
	relayed := prove(signing2, proof.Session, "smoke", nil)
	relayed["spki"] = b64(random(32))
	st, m, _ = api("POST", "/v2/sessions", "", map[string]any{"username": "smoke", "proof": relayed, "deviceName": "Bad", "platform": "windows"})
	want(st, 421, m, "a proof made for another server")
	good := prove(signing2, proof.Session, "smoke", nil)
	st, m, err = api("POST", "/v2/sessions", "", map[string]any{"username": "smoke", "proof": good, "deviceName": "Smoke PC", "platform": "windows"})
	check(err)
	want(st, 200, m, "sign in")
	tokenB := m["token"].(string)
	st, m, _ = api("POST", "/v2/sessions", "", map[string]any{"username": "smoke", "proof": good, "deviceName": "Bad", "platform": "windows"})
	want(st, 409, m, "a proof used twice")
	step("second device signed in after prelogin (a wrong passphrase, a proof for another server and a used proof are refused)")
	st, m, _ = api("GET", "/v2/bundle", tokenB, nil)
	want(st, 200, m, "get bundle")
	n, _ := base64.StdEncoding.DecodeString(m["nonce"].(string))
	ct, _ := base64.StdEncoding.DecodeString(m["ciphertext"].(string))
	block, _ := aes.NewCipher(master2)
	g, _ := cipher.NewGCM(block)
	if pt, err := g.Open(nil, n, ct, []byte("saker-sync v2 bundle")); err != nil || !bytes.Equal(pt, bundle) {
		check(errors.New("device 2 can't decrypt the bundle"))
	}
	step("device 2 decrypts the key bundle")
	bn = random(12)
	st, m, _ = api("PUT", "/v2/bundle", tokenB, map[string]any{"nonce": b64(bn), "ciphertext": b64(vectors.Seal(master2, bn, []byte("saker-sync v2 bundle"), bundleAt(5))), "revision": 5})
	want(st, 409, m, "bundle with a wrong revision")
	st, m, _ = api("PUT", "/v2/bundle", tokenB, map[string]any{"nonce": b64(bn), "ciphertext": b64(vectors.Seal(master2, bn, []byte("saker-sync v2 bundle"), bundleAt(2))), "revision": 2})
	want(st, 200, m, "put bundle")
	step("bundle revision 2 stored (a skipped revision gets 409)")

	// ---- events: device 1 listens, device 2 writes
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/v2/events", nil)
	req.Header.Set("Authorization", "Bearer "+tokenA)
	evClient := &http.Client{Transport: client.Transport}
	ev, err := evClient.Do(req)
	check(err)
	if ev.StatusCode != 200 {
		check(fmt.Errorf("events: %d", ev.StatusCode))
	}
	events := make(chan string, 10)
	go func() {
		sc := bufio.NewScanner(ev.Body)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "data:") {
				events <- sc.Text()
			}
		}
	}()
	time.Sleep(200 * time.Millisecond)

	recID, _ := vectors.RecordID(idKey, "readingList", "https://webkit.org/")
	payload := []byte(`{"v":2,"key":"https://webkit.org/","changed":"1765595700000-0000-x","title":"WebKit","url":"https://webkit.org/","added":"2026-12-13T03:15:00Z","read":false}`)
	rn := random(12)
	aad := "saker-sync v1|" + space + "|readingList|" + recID
	visit := "0f1e2d3c-4b5a-4968-8776-655443322110"
	tomb := []byte(`{"v":2,"changed":"1765595700001-0000-x","deleted":true}`)
	tn := random(12)
	records := []any{
		map[string]any{"space": space, "collection": "readingList", "id": recID, "nonce": b64(rn), "ciphertext": b64(vectors.Seal(dataKey, rn, []byte(aad), payload))},
		map[string]any{"space": space, "collection": "history", "id": visit, "deleted": true, "nonce": b64(tn),
			"ciphertext": b64(vectors.Seal(dataKey, tn, []byte("saker-sync v1|"+space+"|history|"+visit), tomb))},
	}
	st, m, _ = api("POST", "/v2/records", tokenB, map[string]any{"records": records, "bundleRevision": 1})
	want(st, 409, m, "records encrypted with an older bundle")
	st, m, err = api("POST", "/v2/records", tokenB, map[string]any{"records": records, "bundleRevision": 2})
	check(err)
	want(st, 200, m, "post records")
	step("device 2 uploaded an encrypted Reading List record and an encrypted deletion (cursor %v; an older bundle revision gets 409)", m["cursor"])
	select {
	case e := <-events:
		step("device 1 got a change event: %s", e)
	case <-time.After(10 * time.Second):
		check(errors.New("no change event"))
	}
	st, m, _ = api("GET", "/v2/records?since=0", tokenA, nil)
	want(st, 200, m, "get records")
	recs := m["records"].([]any)
	first := recs[0].(map[string]any)
	n, _ = base64.StdEncoding.DecodeString(first["nonce"].(string))
	ct, _ = base64.StdEncoding.DecodeString(first["ciphertext"].(string))
	block, _ = aes.NewCipher(dataKey)
	g, _ = cipher.NewGCM(block)
	pt, err := g.Open(nil, n, ct, []byte(aad))
	if err != nil || !bytes.Equal(pt, payload) || len(recs) != 2 || m["bundleRevision"].(float64) != 2 {
		check(fmt.Errorf("device 1 couldn't read the record back: %v %v", err, m))
	}
	second := recs[1].(map[string]any)
	n, _ = base64.StdEncoding.DecodeString(second["nonce"].(string))
	ct, _ = base64.StdEncoding.DecodeString(second["ciphertext"].(string))
	if pt, err := g.Open(nil, n, ct, []byte("saker-sync v1|"+space+"|history|"+visit)); err != nil || !bytes.Equal(pt, tomb) || second["deleted"] != true {
		check(fmt.Errorf("device 1 couldn't authenticate the deletion: %v %v", err, second))
	}
	step("device 1 read and decrypted it (cursor %v, bundleRevision %v, oldest %v)", m["cursor"], m["bundleRevision"], m["oldest"])
	st, _, _ = api("GET", "/v2/devices", tokenA, nil)
	want(st, 200, nil, "list devices")
	st, m, _ = api("DELETE", "/v2/sessions/current", tokenB, nil)
	want(st, 204, m, "sign out")
	st, m, _ = api("GET", "/v2/bundle", tokenB, nil)
	want(st, 401, m, "signed-out token")
	step("device 2 signed out; its token no longer works")
	fmt.Println("smoke test passed")
}
