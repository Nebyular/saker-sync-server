package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/api"
	"github.com/Nebyular/saker-sync-server/internal/app"
	"github.com/Nebyular/saker-sync-server/internal/backup"
	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
	"github.com/Nebyular/saker-sync-server/internal/ratelimit"
	"github.com/Nebyular/saker-sync-server/internal/store"
	"github.com/Nebyular/saker-sync-server/internal/tlsconf"
	"github.com/Nebyular/saker-sync-server/internal/totp"
)

// clock is a settable clock for the app (admin sessions, TOTP).
type clock struct {
	mu  sync.Mutex
	off time.Duration
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.off)
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.off += d
	c.mu.Unlock()
}

type env struct {
	t     *testing.T
	app   *app.App
	hub   *api.Hub
	srv   *httptest.Server
	clock *clock
	dir   string
	xff   string // X-Forwarded-For sent when a request sets none (for a trusted 127.0.0.1)
}

func newEnv(t *testing.T, mod ...func(*config.Config)) *env {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data dir") // a space, as in real paths
	cfg := config.Default()
	cfg.UpdateCheck = false
	for _, m := range mod {
		m(&cfg)
	}
	cs := config.NewMemory(cfg)
	if err := mkdir(dir); err != nil {
		t.Fatal(err)
	}
	secret, err := app.LoadSecret(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, DBFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	clk := &clock{}
	a := &app.App{Store: st, Config: cs, DataDir: dir, Secret: secret, Version: "1.0.0-test", Limits: app.NewLimits(), Now: clk.Now,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.Backups = &backup.Auto{Store: st, Config: cs, DataDir: dir, SealKey: a.Key("automatic backups"), Version: a.Version, Log: a.Log}
	a.TLS, err = tlsconf.New(cfg, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	hub := api.NewHub(StreamsPerAccount, StreamsTotal)
	h, err := Handler(a, hub)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	a.TLS.NotePresented("test", srv.Certificate())
	t.Cleanup(func() { hub.Close(); srv.Close() })
	return &env{t: t, app: a, hub: hub, srv: srv, clock: clk, dir: dir}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

type resp struct {
	Status int
	Header http.Header
	Body   []byte
}

func (r resp) JSON(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.Body, &m); err != nil {
		t.Fatalf("response isn't a JSON object (%d): %s", r.Status, r.Body)
	}
	return m
}

func (e *env) do(method, path, token string, body any, hdr ...string) resp {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	case string:
		rd = strings.NewReader(b)
	default:
		// Record batches must name the bundle revision that encrypted them (spec 7.7). Tests that
		// don't care get the account's current one.
		if m, ok := b.(map[string]any); ok && method == "POST" && path == "/v1/records" && token != "" {
			if _, set := m["bundleRevision"]; !set {
				var bundle struct{ Revision int64 }
				if r := e.do("GET", "/v1/bundle", token, nil); r.Status == 200 {
					_ = json.Unmarshal(r.Body, &bundle)
				}
				m["bundleRevision"] = max(bundle.Revision, 1)
			}
		}
		if m, ok := b.(map[string]any); ok && path == "/v2/accounts" && m["proof"] == nil && m["username"] != "" {
			e.addCreateProof(m)
		}
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if e.xff != "" {
		req.Header.Set("X-Forwarded-For", e.xff)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, b}
}

func (e *env) invite() string {
	e.t.Helper()
	code := cryptoutil.NewCode(4)
	if _, err := e.app.Store.CreateInvite(context.Background(), cryptoutil.SHA256(cryptoutil.NormaliseCode(code)), "test", time.Now().Add(24*time.Hour)); err != nil {
		e.t.Fatal(err)
	}
	return code
}

type account struct {
	Username string
	AuthKey  []byte
	Token    string
	Device   string
}

func newAccountBody(username, invite string, authKey []byte) map[string]any {
	return map[string]any{
		"username": username, "invite": invite, "authKey": b64(authKey),
		"kdf":        map[string]any{"salt": b64(randBytes(16)), "memory": 65536, "iterations": 3},
		"bundle":     map[string]any{"nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(64))},
		"deviceName": "Test Mac", "platform": "macos",
	}
}

// register makes a version 1 account, as an older server did: new ones are refused.
func (e *env) register(username string) account {
	e.t.Helper()
	key := randBytes(32)
	hash, err := cryptoutil.HashPassword(context.Background(), cryptoutil.APIPool, key, cryptoutil.AuthKeyParams)
	if err != nil {
		e.t.Fatal(err)
	}
	tok := cryptoutil.NewToken()
	_, dev, err := e.app.Store.CreateAccount(context.Background(), 1, username, hash, store.KDF{Salt: randBytes(16), Memory: 65536, Iterations: 3},
		store.Bundle{Nonce: randBytes(12), Ciphertext: randBytes(64)}, nil,
		store.NewDevice{Name: "Test Mac", Platform: "macos", TokenHash: cryptoutil.SHA256(tok), Expires: time.Now().Add(365 * 24 * time.Hour)})
	if err != nil {
		e.t.Fatal(err)
	}
	return account{username, key, tok, dev}
}

func (e *env) signIn(a account, device string) account {
	e.t.Helper()
	r := e.do("POST", "/v1/sessions", "", map[string]any{"username": a.Username, "authKey": b64(a.AuthKey), "deviceName": device, "platform": "windows"})
	if r.Status != http.StatusOK {
		e.t.Fatalf("sign in: %d %s", r.Status, r.Body)
	}
	m := r.JSON(e.t)
	a.Token, a.Device = m["token"].(string), m["device"].(string)
	return a
}

func rec(space, coll, id string, size int) map[string]any {
	return map[string]any{"space": space, "collection": coll, "id": id, "nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(size))}
}

// tomb is a deletion: an encrypted tombstone (spec 5.1), here random bytes of a typical size.
func tomb(space, coll, id string) map[string]any {
	r := rec(space, coll, id, 80)
	r["deleted"] = true
	return r
}

// ---- admin browser

type browser struct {
	e      *env
	client *http.Client
	origin string
}

func (e *env) browser() *browser {
	jar, _ := cookiejar.New(nil)
	c := *e.srv.Client()
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &browser{e: e, client: &c, origin: e.srv.URL}
}

func (b *browser) get(path string) resp {
	b.e.t.Helper()
	res, err := b.client.Get(b.e.srv.URL + path)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, body}
}

func (b *browser) post(path string, form url.Values, hdr ...string) resp {
	b.e.t.Helper()
	req, _ := http.NewRequest("POST", b.e.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if b.origin != "" {
		req.Header.Set("Origin", b.origin)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i+1] == "" {
			req.Header.Del(hdr[i])
		} else {
			req.Header.Set(hdr[i], hdr[i+1])
		}
	}
	res, err := b.client.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, body}
}

var (
	csrfRE   = regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`)
	secretRE = regexp.MustCompile(`<code class="secret" data-copy>([A-Z2-7 ]+)</code>`)
	codesRE  = regexp.MustCompile(`<li><code>([A-Z0-9-]{19})</code></li>`)
	inviteRE = regexp.MustCompile(`<code class="big" data-copy>([A-Z0-9-]{19})</code>`)
)

func csrfOf(t *testing.T, body []byte) string {
	t.Helper()
	m := csrfRE.FindSubmatch(body)
	if m == nil {
		t.Fatalf("no CSRF token in page:\n%s", body)
	}
	return string(m[1])
}

func secretOf(t *testing.T, body []byte) []byte {
	t.Helper()
	m := secretRE.FindSubmatch(body)
	if m == nil {
		t.Fatalf("no TOTP secret in page")
	}
	s, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(string(m[1]), " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const adminUser, adminPass = "owner", "correct horse battery staple"

// setup runs the setup web app and returns a signed-in browser, the TOTP secret and the recovery codes.
func (e *env) setup() (*browser, []byte, []string) {
	t := e.t
	t.Helper()
	code := e.app.NewSetupCode()
	b := e.browser()
	r := b.get("/admin/setup")
	r = b.post("/admin/setup/code", url.Values{"csrf": {csrfOf(t, r.Body)}, "code": {strings.ToLower(code)}})
	if r.Status != http.StatusSeeOther {
		t.Fatalf("setup code: %d %s", r.Status, r.Body)
	}
	r = b.get("/admin/setup")
	secret := secretOf(t, r.Body)
	r = b.post("/admin/setup/admin", url.Values{"csrf": {csrfOf(t, r.Body)}, "username": {adminUser}, "password": {adminPass},
		"confirm": {adminPass}, "code": {totp.Code(secret, e.clock.Now())}})
	if r.Status != http.StatusOK {
		t.Fatalf("create admin: %d %s", r.Status, r.Body)
	}
	var codes []string
	for _, m := range codesRE.FindAllSubmatch(r.Body, -1) {
		codes = append(codes, string(m[1]))
	}
	if len(codes) != 10 {
		t.Fatalf("want 10 recovery codes, got %d", len(codes))
	}
	return b, secret, codes
}

// login signs in a new browser (advancing the clock past the last TOTP step).
func (e *env) login(secret []byte) *browser {
	e.t.Helper()
	e.clock.Advance(31 * time.Second)
	b := e.browser()
	r := b.get("/admin/login")
	r = b.post("/admin/login", url.Values{"csrf": {csrfOf(e.t, r.Body)}, "username": {adminUser}, "password": {adminPass},
		"code": {totp.Code(secret, e.clock.Now())}})
	if r.Status != http.StatusSeeOther || r.Header.Get("Location") != "/admin" {
		e.t.Fatalf("login: %d %s", r.Status, r.Body)
	}
	return b
}

func (b *browser) csrf(page string) string {
	r := b.get(page)
	if r.Status != http.StatusOK {
		b.e.t.Fatalf("GET %s: %d", page, r.Status)
	}
	return csrfOf(b.e.t, r.Body)
}

func mustStatus(t *testing.T, r resp, want int) {
	t.Helper()
	if r.Status != want {
		t.Fatalf("status %d, want %d: %s", r.Status, want, truncate(r.Body))
	}
}

func truncate(b []byte) string {
	if len(b) > 600 {
		return string(b[:600]) + "…"
	}
	return string(b)
}

func errCode(t *testing.T, r resp) string {
	t.Helper()
	m := r.JSON(t)
	s, _ := m["error"].(string)
	if _, ok := m["message"].(string); !ok {
		t.Fatalf("error without message: %s", r.Body)
	}
	return s
}

func num(v any) int64 {
	f, _ := v.(float64)
	return int64(f)
}

var _ = fmt.Sprint

func mkdir(p string) error { return os.MkdirAll(p, 0o700) }

func newLooseLimiter() *ratelimit.Limiter { return ratelimit.NewLimiter(time.Millisecond, 1000) }

func strconv64(n int64) string { return strconv.FormatInt(n, 10) }
