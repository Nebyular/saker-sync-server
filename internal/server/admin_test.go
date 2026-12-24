package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/backup"
	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/netutil"
	"github.com/Nebyular/saker-sync-server/internal/store"
	"github.com/Nebyular/saker-sync-server/internal/totp"
)

func TestSetupGating(t *testing.T) {
	e := newEnv(t)
	b := e.browser()
	// Before setup, everything leads to the setup page, and nothing else works.
	for _, p := range []string{"/admin", "/admin/users", "/admin/login", "/admin/settings"} {
		r := b.get(p)
		if r.Status != http.StatusSeeOther || r.Header.Get("Location") != "/admin/setup" {
			t.Fatalf("%s before setup: %d %s", p, r.Status, r.Header.Get("Location"))
		}
	}
	code := e.app.NewSetupCode()
	r := b.get("/admin/setup")
	mustStatus(t, r, 200)
	csrf := csrfOf(t, r.Body)
	// The admin form isn't reachable without the code.
	r = b.post("/admin/setup/admin", url.Values{"csrf": {csrf}, "username": {"x"}, "password": {adminPass}, "confirm": {adminPass}, "code": {"123456"}})
	if r.Status != http.StatusSeeOther || r.Header.Get("Location") != "/admin/setup" {
		t.Fatalf("admin form without code: %d", r.Status)
	}
	// A missing CSRF token is refused.
	mustStatus(t, b.post("/admin/setup/code", url.Values{"code": {code}}), 403)
	// Wrong codes lock out after five tries, even before the right one.
	for i := 0; i < 5; i++ {
		r = b.post("/admin/setup/code", url.Values{"csrf": {csrf}, "code": {"WRNG-WRNG-WRNG-WRNG"}})
		if !strings.Contains(string(r.Body), "setup code is wrong") {
			t.Fatalf("wrong code %d: %s", i, truncate(r.Body))
		}
	}
	r = b.post("/admin/setup/code", url.Values{"csrf": {csrf}, "code": {code}})
	if !strings.Contains(string(r.Body), "Too many attempts") {
		t.Fatalf("no setup lockout: %d %s", r.Status, truncate(r.Body))
	}
	e.app.Limits.SetupFail.Succeed(e.ipKey())

	// The real setup.
	admin, secret, codes := e.setup()
	_ = codes
	// The old code no longer works, and setup pages send you to the app.
	r = admin.get("/admin/setup")
	if r.Status != http.StatusSeeOther || r.Header.Get("Location") != "/admin" {
		t.Fatalf("setup after done: %d", r.Status)
	}
	if e.app.CheckSetupCode(code) {
		t.Fatal("setup code still valid")
	}
	b2 := e.browser()
	r = b2.post("/admin/setup/admin", url.Values{"csrf": {csrf}, "username": {"evil"}, "password": {adminPass}, "confirm": {adminPass},
		"code": {totp.Code(secret, e.clock.Now())}})
	if r.Status != http.StatusSeeOther {
		t.Fatalf("second admin: %d", r.Status)
	}
	if a, _ := e.app.Store.GetAdmin(context.Background()); a.Username != adminUser {
		t.Fatal("admin replaced")
	}
	// Setup continues signed in: connection and first invite.
	r = admin.get("/admin/setup/access")
	mustStatus(t, r, 200)
	r = admin.post("/admin/setup/access", url.Values{"csrf": {csrfOf(t, r.Body)}, "tls": {"self-signed"}})
	if r.Status != http.StatusSeeOther || r.Header.Get("Location") != "/admin/setup/invite" {
		t.Fatalf("access: %d %s", r.Status, truncate(r.Body))
	}
	r = admin.get("/admin/setup/invite")
	r = admin.post("/admin/setup/invite", url.Values{"csrf": {csrfOf(t, r.Body)}, "note": {"Mum's iPad"}, "days": {"3"}})
	mustStatus(t, r, 200)
	inv := inviteRE.FindSubmatch(r.Body)
	if inv == nil || !bytes.Contains(r.Body, []byte(`<svg class="qr"`)) {
		t.Fatalf("invite page: %s", truncate(r.Body))
	}
	// The invite works for the API.
	mustStatus(t, e.do("POST", "/v1/accounts", "", newAccountBody("mum", string(inv[1]), randBytes(32))), 201)
}

func (e *env) ipKey() string { return "loopback" }

func TestAdminLoginAndCookies(t *testing.T) {
	e := newEnv(t)
	_, secret, codes := e.setup()
	e.clock.Advance(31 * time.Second)

	b := e.browser()
	r := b.get("/admin/login")
	csrf := csrfOf(t, r.Body)
	try := func(user, pass, code string) resp {
		return b.post("/admin/login", url.Values{"csrf": {csrf}, "username": {user}, "password": {pass}, "code": {code}})
	}
	if r := try(adminUser, "wrong password!!", totp.Code(secret, e.clock.Now())); !strings.Contains(string(r.Body), "username, password or code is wrong") {
		t.Fatalf("wrong password: %s", truncate(r.Body))
	}
	if r := try(adminUser, adminPass, "000000"); !strings.Contains(string(r.Body), "is wrong") {
		t.Fatal("wrong code accepted")
	}
	// A recovery code works once.
	r = try(adminUser, adminPass, strings.ToLower(codes[0]))
	if r.Status != http.StatusSeeOther {
		t.Fatalf("recovery code: %d %s", r.Status, truncate(r.Body))
	}
	var cookie *http.Cookie
	for _, c := range (&http.Response{Header: r.Header}).Cookies() {
		if c.Name == "__Host-saker-admin" {
			cookie = c
		}
	}
	if cookie == nil || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" ||
		cookie.Domain != "" || cookie.MaxAge != 12*3600 {
		t.Fatalf("session cookie: %+v", cookie)
	}
	b3 := e.browser()
	r = b3.get("/admin/login")
	r = b3.post("/admin/login", url.Values{"csrf": {csrfOf(t, r.Body)}, "username": {adminUser}, "password": {adminPass}, "code": {codes[0]}})
	if r.Status == http.StatusSeeOther {
		t.Fatal("recovery code used twice")
	}
	// A TOTP code can't be replayed.
	e.clock.Advance(31 * time.Second)
	code := totp.Code(secret, e.clock.Now())
	b4 := e.browser()
	r = b4.get("/admin/login")
	c4 := csrfOf(t, r.Body)
	mustStatus(t, b4.post("/admin/login", url.Values{"csrf": {c4}, "username": {adminUser}, "password": {adminPass}, "code": {code}}), http.StatusSeeOther)
	b5 := e.browser()
	r = b5.get("/admin/login")
	r = b5.post("/admin/login", url.Values{"csrf": {csrfOf(t, r.Body)}, "username": {adminUser}, "password": {adminPass}, "code": {code}})
	if r.Status == http.StatusSeeOther {
		t.Fatal("TOTP code replayed")
	}
	// Lockout: after five failures from one address, even the right answer is refused.
	e.app.Limits.AdminIP = newLooseLimiter()
	b6 := e.browser()
	r = b6.get("/admin/login")
	c6 := csrfOf(t, r.Body)
	for i := 0; i < 6; i++ {
		b6.post("/admin/login", url.Values{"csrf": {c6}, "username": {adminUser}, "password": {"nope nope nope nope"}, "code": {"123456"}})
	}
	e.clock.Advance(31 * time.Second)
	r = b6.post("/admin/login", url.Values{"csrf": {c6}, "username": {adminUser}, "password": {adminPass}, "code": {totp.Code(secret, e.clock.Now())}})
	if !strings.Contains(string(r.Body), "Too many attempts") {
		t.Fatalf("no admin lockout: %d %s", r.Status, truncate(r.Body))
	}
	// The sign-in log records attempts.
	log, _ := e.app.Store.SignIns(context.Background(), 100)
	if len(log) < 5 {
		t.Fatalf("sign-in log has %d entries", len(log))
	}
	// Sign out ends the session.
	b.get("/admin")
	mustStatus(t, b.post("/admin/logout", url.Values{"csrf": {b.csrf("/admin")}}), http.StatusSeeOther)
	if r := b.get("/admin"); r.Header.Get("Location") != "/admin/login" {
		t.Fatal("still signed in after sign-out")
	}
}

func TestAdminCSRFAndOrigin(t *testing.T) {
	e := newEnv(t)
	b, _, _ := e.setup()
	csrf := b.csrf("/admin/invites")
	form := url.Values{"csrf": {csrf}, "days": {"7"}}
	mustStatus(t, b.post("/admin/invites", form), 200)
	// Wrong or missing token.
	mustStatus(t, b.post("/admin/invites", url.Values{"csrf": {strings.Repeat("0", 64)}, "days": {"7"}}), 403)
	mustStatus(t, b.post("/admin/invites", url.Values{"days": {"7"}}), 403)
	// Wrong Origin, no Origin, or a cross-site fetch.
	mustStatus(t, b.post("/admin/invites", form, "Origin", "https://evil.example"), 403)
	mustStatus(t, b.post("/admin/invites", form, "Origin", "http://"+strings.TrimPrefix(e.srv.URL, "https://")), 403)
	mustStatus(t, b.post("/admin/invites", form, "Origin", ""), 403)
	mustStatus(t, b.post("/admin/invites", form, "Sec-Fetch-Site", "cross-site"), 403)
	mustStatus(t, b.post("/admin/invites", form, "Sec-Fetch-Site", "same-origin"), 200)
	// Login forms are protected too.
	b2 := e.browser()
	b2.get("/admin/login")
	mustStatus(t, b2.post("/admin/login", url.Values{"username": {adminUser}, "password": {adminPass}, "code": {"123456"}}), 403)
}

func TestAdminReauth(t *testing.T) {
	e := newEnv(t)
	b, secret, _ := e.setup()
	csrf := b.csrf("/admin/invites")
	e.clock.Advance(16 * time.Minute)
	r := b.post("/admin/invites", url.Values{"csrf": {csrf}, "days": {"7"}, "back": {"/admin/invites"}})
	if r.Status != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/admin/reauth?next=%2Fadmin%2Finvites") {
		t.Fatalf("stale session: %d %s", r.Status, r.Header.Get("Location"))
	}
	// Reading pages doesn't need re-entry.
	mustStatus(t, b.get("/admin/users"), 200)
	r = b.get("/admin/reauth?next=/admin/invites")
	mustStatus(t, r, 200)
	r = b.post("/admin/reauth", url.Values{"csrf": {csrfOf(t, r.Body)}, "next": {"//evil.example/"}, "password": {adminPass},
		"code": {totp.Code(secret, e.clock.Now())}})
	if r.Status != http.StatusSeeOther || r.Header.Get("Location") != "/admin" {
		t.Fatalf("reauth: %d %s", r.Status, r.Header.Get("Location"))
	}
	// The session has a new id and token; the old token no longer works.
	mustStatus(t, b.post("/admin/invites", url.Values{"csrf": {csrf}, "days": {"7"}}), 403)
	mustStatus(t, b.post("/admin/invites", url.Values{"csrf": {b.csrf("/admin/invites")}, "days": {"7"}}), 200)
	// Sessions end after 12 hours.
	e.clock.Advance(13 * time.Hour)
	e.app.Store.SetClock(e.clock.Now)
	defer e.app.Store.SetClock(time.Now)
	if r := b.get("/admin"); r.Header.Get("Location") != "/admin/login" {
		t.Fatalf("session older than 12 h: %d", r.Status)
	}
}

// adminRequest sends a request straight to the handler with a chosen peer address.
func adminRequest(t *testing.T, e *env, remote string, hdr ...string) int {
	t.Helper()
	h, _ := Handler(e.app, e.hub)
	req := httptest.NewRequest("GET", "https://sync.example/admin/login", nil)
	req.RemoteAddr = remote
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w.Code
}

func TestAdminNetworkRestriction(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.AdminNetworks = []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"}
	})
	allowed := func(code int) bool { return code != http.StatusForbidden }
	cases := []struct {
		remote string
		hdr    []string
		want   bool
	}{
		{"127.0.0.1:5000", nil, true},
		{"[::1]:5000", nil, true},
		{"192.168.1.20:5000", nil, true},
		{"10.1.2.3:5000", nil, true},
		{"[fd00::5]:5000", nil, true},
		{"203.0.113.9:5000", nil, false},                                         // public, refused by default
		{"[2001:db8::1]:5000", nil, false},                                       // public IPv6
		{"100.64.1.1:5000", nil, false},                                          // carrier-grade NAT isn't private
		{"192.168.1.20:5000", []string{"X-Forwarded-For", "203.0.113.9"}, false}, // an untrusted proxy
		{"192.168.1.20:5000", []string{"Forwarded", "for=203.0.113.9"}, false},
	}
	for _, c := range cases {
		if got := allowed(adminRequest(t, e, c.remote, c.hdr...)); got != c.want {
			t.Errorf("%s %v: allowed=%v", c.remote, c.hdr, got)
		}
	}
	// The API is reachable from anywhere.
	h, _ := Handler(e.app, e.hub)
	req := httptest.NewRequest("GET", "https://sync.example/v1/info", nil)
	req.RemoteAddr = "203.0.113.9:5000"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("API from public address: %d", w.Code)
	}

	// With a trusted proxy, its X-Forwarded-For decides.
	e.app.Config.Update(func(c *config.Config) { c.TrustedProxies = []string{"172.18.0.2"} })
	for _, c := range cases[:0] {
		_ = c
	}
	if !allowed(adminRequest(t, e, "172.18.0.2:4000", "X-Forwarded-For", "192.168.1.30")) {
		t.Error("trusted proxy with private client refused")
	}
	if allowed(adminRequest(t, e, "172.18.0.2:4000", "X-Forwarded-For", "203.0.113.9")) {
		t.Error("trusted proxy with public client allowed")
	}
	if allowed(adminRequest(t, e, "172.18.0.2:4000", "X-Forwarded-For", "192.168.1.30, 203.0.113.9")) {
		t.Error("spoofed left-most X-Forwarded-For believed")
	}
	if code := adminRequest(t, e, "172.18.0.2:4000", "X-Forwarded-For", "garbage"); code != http.StatusBadRequest {
		t.Errorf("malformed X-Forwarded-For: %d", code)
	}
	if code := adminRequest(t, e, "172.18.0.2:4000"); code != http.StatusBadRequest {
		t.Errorf("trusted proxy without X-Forwarded-For: %d", code)
	}
	// The allowlist can be widened.
	e.app.Config.Update(func(c *config.Config) {
		c.AdminNetworks = append(c.AdminNetworks, "203.0.113.0/24")
		c.TrustedProxies = nil
	})
	if !allowed(adminRequest(t, e, "203.0.113.9:5000")) {
		t.Error("added network refused")
	}
}

var inlineScript = regexp.MustCompile(`<script(?:\s[^>]*)?>[^<]|<script>|\son[a-z]+=|\sstyle=`)

func TestAdminPages(t *testing.T) {
	e := newEnv(t)
	b, _, _ := e.setup()
	a := e.register("alice")
	_ = a
	for _, p := range []string{"/admin", "/admin/users", "/admin/invites", "/admin/devices", "/admin/security", "/admin/backups", "/admin/settings"} {
		r := b.get(p)
		mustStatus(t, r, 200)
		if m := inlineScript.Find(r.Body); m != nil {
			t.Errorf("%s has inline script or style: %q", p, m)
		}
		if !bytes.Contains(r.Body, []byte(`<script src="/admin/static/app.js" defer></script>`)) || bytes.Contains(r.Body, []byte("http://")) {
			t.Errorf("%s: assets", p)
		}
		// Every input has a label.
		for _, id := range regexp.MustCompile(`<(?:input|select|textarea) id="([^"]+)"`).FindAllSubmatch(r.Body, -1) {
			if !bytes.Contains(r.Body, []byte(`for="`+string(id[1])+`"`)) {
				t.Errorf("%s: no label for %s", p, id[1])
			}
		}
	}
	if r := b.get("/admin/users"); !bytes.Contains(r.Body, []byte("alice")) {
		t.Fatal("user missing")
	}
	if r := b.get("/admin/devices"); !bytes.Contains(r.Body, []byte("Test Mac")) {
		t.Fatal("device missing")
	}
	if r := b.get("/admin/static/app.css"); r.Status != 200 || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/css") {
		t.Fatalf("css: %d %s", r.Status, r.Header.Get("Content-Type"))
	}
	if r := b.get("/admin/static/../admin.go"); r.Status == 200 {
		t.Fatal("path traversal")
	}
	mustStatus(t, b.get("/admin/admin.go"), 404)
	mustStatus(t, b.get("/admin/nope"), 404)
}

func TestAdminUserAndDeviceActions(t *testing.T) {
	e := newEnv(t)
	b, _, _ := e.setup()
	a := e.register("alice")
	acc, _ := e.app.Store.AccountByUsername(context.Background(), "alice")
	id := func() string { return strings.TrimSpace(strings.Repeat(" ", 0) + itoa(acc.ID)) }
	csrf := b.csrf("/admin/users")
	mustStatus(t, b.post("/admin/users/"+id()+"/lock", url.Values{"csrf": {csrf}}), http.StatusSeeOther)
	mustStatus(t, e.do("GET", "/v1/devices", a.Token, nil), 403)
	mustStatus(t, b.post("/admin/users/"+id()+"/unlock", url.Values{"csrf": {csrf}}), http.StatusSeeOther)
	mustStatus(t, e.do("GET", "/v1/devices", a.Token, nil), 200)
	// Delete needs the typed username.
	r := b.post("/admin/users/"+id()+"/delete", url.Values{"csrf": {csrf}, "confirm": {"ALICE"}})
	if r.Header.Get("Location") != "/admin/users?error=confirm" {
		t.Fatalf("delete without confirmation: %s", r.Header.Get("Location"))
	}
	second := e.signIn(a, "Phone")
	mustStatus(t, b.post("/admin/devices/"+second.Device+"/remove", url.Values{"csrf": {csrf}}), http.StatusSeeOther)
	mustStatus(t, e.do("GET", "/v1/devices", second.Token, nil), 401)
	mustStatus(t, b.post("/admin/users/"+id()+"/delete", url.Values{"csrf": {csrf}, "confirm": {"alice"}}), http.StatusSeeOther)
	mustStatus(t, e.do("GET", "/v1/devices", a.Token, nil), 401)

	// Invites: revoke.
	b.post("/admin/invites", url.Values{"csrf": {csrf}, "days": {"1"}})
	list, _ := e.app.Store.Invites(context.Background())
	mustStatus(t, b.post("/admin/invites/"+itoa(list[0].ID)+"/revoke", url.Values{"csrf": {csrf}}), http.StatusSeeOther)
	if l, _ := e.app.Store.Invites(context.Background()); len(l) != len(list)-1 {
		t.Fatal("invite not revoked")
	}
}

func itoa(n int64) string { return strconv64(n) }

func TestAdminSecurityActions(t *testing.T) {
	e := newEnv(t)
	b, secret, _ := e.setup()
	other := e.login(secret)
	csrf := b.csrf("/admin/security")

	// A session alone can't replace the recovery codes or the authenticator.
	for _, p := range []string{"/admin/security/recovery", "/admin/security/totp/new"} {
		mustStatus(t, b.post(p, url.Values{"csrf": {csrf}}), 422)
		mustStatus(t, b.post(p, url.Values{"csrf": {csrf}, "current": {adminPass}, "code": {"000000"}}), 422)
	}
	confirm := func() url.Values {
		e.clock.Advance(31 * time.Second)
		return url.Values{"csrf": {csrf}, "current": {adminPass}, "code": {totp.Code(secret, e.clock.Now())}}
	}
	// New recovery codes.
	r := b.post("/admin/security/recovery", confirm())
	mustStatus(t, r, 200)
	if n := len(codesRE.FindAll(r.Body, -1)); n != 10 {
		t.Fatalf("new codes: %d", n)
	}
	// New authenticator.
	r = b.post("/admin/security/totp/new", confirm())
	newSecret := secretOf(t, r.Body)
	e.clock.Advance(31 * time.Second)
	r = b.post("/admin/security/totp", url.Values{"csrf": {csrf}, "code": {totp.Code(newSecret, e.clock.Now())}})
	if r.Header.Get("Location") != "/admin/security?done=totp" {
		t.Fatalf("totp: %d %s", r.Status, truncate(r.Body))
	}
	if r := other.get("/admin"); r.Header.Get("Location") != "/admin/login" {
		t.Fatal("other session survived a new authenticator")
	}
	// The networks list can't lock out the current admin.
	r = b.post("/admin/security/networks", url.Values{"csrf": {csrf}, "networks": {"10.0.0.0/8"}})
	if !strings.Contains(string(r.Body), "locked out") {
		t.Fatalf("networks lock-out: %s", truncate(r.Body))
	}
	mustStatus(t, b.post("/admin/security/networks", url.Values{"csrf": {csrf}, "networks": {"127.0.0.1\n::1\nnot-a-network"}}), 422)
	mustStatus(t, b.post("/admin/security/networks", url.Values{"csrf": {csrf}, "networks": {"127.0.0.0/8\n::1"}}), http.StatusSeeOther)
	// Sign out everywhere else.
	other = e.login(newSecret)
	mustStatus(t, b.post("/admin/security/signout", url.Values{"csrf": {csrf}}), http.StatusSeeOther)
	csrf = b.csrf("/admin/security")
	if r := other.get("/admin"); r.Header.Get("Location") != "/admin/login" {
		t.Fatal("other session survived")
	}
	// Password change.
	r = b.post("/admin/security/password", url.Values{"csrf": {csrf}, "current": {"wrong wrong wrong"}, "password": {"another long password"}, "confirm": {"another long password"}})
	mustStatus(t, r, 422)
	r = b.post("/admin/security/password", url.Values{"csrf": {csrf}, "current": {adminPass}, "password": {"short"}, "confirm": {"short"}})
	mustStatus(t, r, 422)
	mustStatus(t, b.post("/admin/security/password", url.Values{"csrf": {csrf}, "current": {adminPass}, "password": {"another long password"}, "confirm": {"another long password"}}), http.StatusSeeOther)
	a, _ := e.app.Store.GetAdmin(context.Background())
	if strings.Contains(a.PwHash, "another") || !strings.HasPrefix(a.PwHash, "$argon2id$") {
		t.Fatal("password not stored as Argon2id")
	}
	// The TOTP secret is stored encrypted.
	if bytes.Contains(a.TOTPEnc, newSecret) {
		t.Fatal("TOTP secret stored in the clear")
	}
}

func TestAdminSettingsAndRestart(t *testing.T) {
	e := newEnv(t)
	b, _, _ := e.setup()
	restarted := make(chan struct{}, 1)
	e.app.Restart = func() { restarted <- struct{}{} }
	csrf := b.csrf("/admin/settings")
	r := b.post("/admin/settings", url.Values{"csrf": {csrf}, "registration": {"closed"}, "recordKiB": {"128"}, "batchRecords": {"100"},
		"batchMiB": {"2"}, "accountMiB": {"512"}, "logLevel": {"warn"}, "proxies": {"10.0.0.1"}})
	mustStatus(t, r, http.StatusSeeOther)
	c := e.app.Config.Get()
	if c.Registration != "closed" || c.Limits.RecordBytes != 128<<10 || c.Limits.BatchRecords != 100 || c.LogLevel != "warn" || c.UpdateCheck ||
		len(c.TrustedProxies) != 1 {
		t.Fatalf("settings: %+v", c)
	}
	if m := e.do("GET", "/v1/info", "", nil).JSON(t); m["registration"] != "closed" || num(m["limits"].(map[string]any)["recordBytes"]) != 128<<10 {
		t.Fatalf("info after settings: %v", m)
	}
	mustStatus(t, b.post("/admin/settings", url.Values{"csrf": {csrf}, "registration": {"open"}, "recordKiB": {"128"}, "batchRecords": {"100"},
		"batchMiB": {"2"}, "accountMiB": {"512"}, "logLevel": {"warn"}}), 422)
	// A connection change asks for a restart.
	r = b.post("/admin/settings", url.Values{"csrf": {csrf}, "section": {"access"}, "tls": {"acme"}, "domain": {"sync.example.com"}})
	mustStatus(t, r, http.StatusSeeOther)
	if r := b.get("/admin"); !bytes.Contains(r.Body, []byte("Restart Now")) {
		t.Fatal("no restart banner")
	}
	mustStatus(t, b.post("/admin/settings", url.Values{"csrf": {csrf}, "section": {"access"}, "tls": {"acme"}, "domain": {"not a domain"}}), 422)
	mustStatus(t, b.post("/admin/restart", url.Values{"csrf": {csrf}}), http.StatusSeeOther)
	select {
	case <-restarted:
	case <-time.After(3 * time.Second):
		t.Fatal("no restart")
	}
}

func TestAdminBackupDownloadAndRestore(t *testing.T) {
	e := newEnv(t)
	b, _, _ := e.setup()
	a := e.register("alice")
	mustStatus(t, e.do("POST", "/v1/records", a.Token, map[string]any{"records": []any{rec("s", "history", "x", 40)}}), 200)
	csrf := b.csrf("/admin/backups")
	mustStatus(t, b.post("/admin/backups/download", url.Values{"csrf": {csrf}, "passphrase": {"short"}, "confirm": {"short"}}), 422)
	r := b.post("/admin/backups/download", url.Values{"csrf": {csrf}, "passphrase": {"backup passphrase 1"}, "confirm": {"backup passphrase 1"}})
	mustStatus(t, r, 200)
	if !strings.Contains(r.Header.Get("Content-Disposition"), ".sksbak") || !bytes.HasPrefix(r.Body, []byte("SKSYNCB1")) {
		t.Fatalf("backup download: %v", r.Header)
	}
	if bytes.Contains(r.Body, []byte("SQLite format 3")) || bytes.Contains(r.Body, []byte("alice")) {
		t.Fatal("backup isn't encrypted")
	}
	file := filepath.Join(t.TempDir(), "b.sksbak")
	os.WriteFile(file, r.Body, 0o600)

	// Restore into an empty folder.
	dir := t.TempDir()
	if _, _, err := backup.Restore(file, "wrong passphrase!", dir, false); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if _, _, err := backup.Restore(file, "backup passphrase 1", dir, false); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "sync.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	acc, err := st.AccountByUsername(context.Background(), "alice")
	if err != nil {
		t.Fatal("restored database lacks the account")
	}
	// Devices must see their cursor below oldest and resync.
	if acc.Cursor != 1+store.RestoreGap || acc.Oldest != acc.Cursor {
		t.Fatalf("cursor after restore: %d oldest %d", acc.Cursor, acc.Oldest)
	}
	sec, _ := os.ReadFile(filepath.Join(dir, "secret.key"))
	if !bytes.Equal(sec, e.app.Secret) {
		t.Fatal("restored secret differs")
	}
	if a, err := st.GetAdmin(context.Background()); err != nil || a.Username != adminUser {
		t.Fatal("restored database lacks the admin")
	}
	// Admin sessions never come back; device sessions do unless asked.
	if ss, _ := st.AdminSessions(context.Background()); len(ss) != 0 {
		t.Fatal("admin sessions restored")
	}
	if ds, _ := st.Devices(context.Background(), 0); len(ds) != 1 {
		t.Fatal("device sessions not restored")
	}
	dir2 := t.TempDir()
	if _, _, err := backup.Restore(file, "backup passphrase 1", dir2, true); err != nil {
		t.Fatal(err)
	}
	st2, _ := store.Open(filepath.Join(dir2, "sync.db"))
	defer st2.Close()
	if ds, _ := st2.Devices(context.Background(), 0); len(ds) != 0 {
		t.Fatal("a restore that signs devices out left some")
	}

	// Automatic backups to a folder.
	bdir := filepath.Join(t.TempDir(), "auto")
	r = b.post("/admin/backups/auto", url.Values{"csrf": {csrf}, "interval": {"24"}, "dir": {bdir}, "keep": {"2"}})
	mustStatus(t, r, 422) // needs a passphrase first
	mustStatus(t, b.post("/admin/backups/auto", url.Values{"csrf": {csrf}, "interval": {"24"}, "dir": {bdir}, "keep": {"2"},
		"passphrase": {"automatic passphrase"}, "confirm": {"automatic passphrase"}}), http.StatusSeeOther)
	for i := 0; i < 3; i++ {
		mustStatus(t, b.post("/admin/backups/now", url.Values{"csrf": {csrf}}), http.StatusSeeOther)
		time.Sleep(1100 * time.Millisecond) // file names have one-second resolution
	}
	files, _ := filepath.Glob(filepath.Join(bdir, "*.sksbak"))
	if len(files) != 2 {
		t.Fatalf("kept %d backups, want 2", len(files))
	}
	stored, _ := e.app.Store.Meta(context.Background(), "backup.autoKey")
	if strings.Contains(stored, "automatic passphrase") {
		t.Fatal("passphrase stored")
	}
	if _, _, err := backup.Restore(files[1], "automatic passphrase", t.TempDir(), true); err != nil {
		t.Fatal("automatic backup doesn't restore:", err)
	}
}

func TestAdminDefaultNetworksAndContainer(t *testing.T) {
	old := config.LocalNetworks
	defer func() { config.LocalNetworks = old }()
	config.LocalNetworks = func() []netip.Prefix {
		return netutil.LocalNetworks([]netutil.Iface{
			{Name: "en0", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.20/24")}},
			{Name: "docker0", Prefixes: []netip.Prefix{netip.MustParsePrefix("172.17.0.1/16")}},
		})
	}
	e := newEnv(t) // default: "local"
	allowed := func(remote string) bool { return adminRequest(t, e, remote) != http.StatusForbidden }
	if !allowed("127.0.0.1:1") || !allowed("192.168.1.50:1") {
		t.Fatal("loopback or own LAN refused")
	}
	for _, r := range []string{"192.168.2.50:1", "172.17.0.1:1", "10.0.0.5:1", "203.0.113.9:1"} {
		if allowed(r) {
			t.Fatalf("%s allowed by the default list", r)
		}
	}
	// In a container, only loopback until SAKER_SYNC_ADMIN_NETWORKS is set.
	e.app.Container = true
	if allowed("192.168.1.50:1") || !allowed("127.0.0.1:1") {
		t.Fatal("container default")
	}
	cs, err := config.Load(t.TempDir(), func(k string) string {
		return map[string]string{"SAKER_SYNC_ADMIN_NETWORKS": "192.168.1.0/24"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	e.app.Config = cs
	if !allowed("192.168.1.50:1") {
		t.Fatal("container with SAKER_SYNC_ADMIN_NETWORKS refused its network")
	}
}
