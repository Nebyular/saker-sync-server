package server

// Regression tests for the security audit of 2026-12-24.

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
	"github.com/Nebyular/saker-sync-server/internal/store"
	"github.com/Nebyular/saker-sync-server/internal/totp"
)

// A device removed, or an account locked, while its upload is under way can't finish it.
func TestUploadEndsWithSession(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	acc, _ := e.app.Store.AccountByUsername(context.Background(), "alice")
	phone, tablet := e.signIn(a, "Phone"), e.signIn(a, "Tablet")
	head, tail := paddedBatch(10)
	removed := e.pipeUpload("/v1/records", phone.Token, head)
	locked := e.pipeUpload("/v1/records", tablet.Token, head)
	time.Sleep(300 * time.Millisecond)
	mustStatus(t, e.do("DELETE", "/v1/devices/"+phone.Device, a.Token, nil), 204)
	if s := removed(tail); s != 401 {
		t.Fatalf("removed device's upload: %d", s)
	}
	if err := e.app.Store.SetLocked(context.Background(), acc.ID, true); err != nil {
		t.Fatal(err)
	}
	if s := locked(tail); s != 403 {
		t.Fatalf("locked account's upload: %d", s)
	}
}

// A batch of tiny elements is refused at the limit, not after decoding them all.
func TestManyTinyRecords(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	body := []byte(`{"bundleRevision":1,"records":[` + strings.Repeat("{},", 1_000_000) + `{}]}`)
	if r := e.do("POST", "/v1/records", a.Token, body); r.Status != 413 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	mustStatus(t, e.do("POST", "/v1/records", a.Token, []byte(`{"bundleRevision":1,"records":"x"}`)), 400)
	mustStatus(t, e.do("POST", "/v1/records", a.Token, []byte(`{"bundleRevision":1,"records":null}`)), 400)
}

// Web pages can't use the API, so they can't use up a visitor's sign-in attempts.
func TestAPIRefusesWebPages(t *testing.T) {
	e := newEnv(t)
	body := map[string]any{"username": "alice"}
	mustStatus(t, e.do("POST", "/v1/prelogin", "", body, "Origin", "https://evil.example"), 403)
	mustStatus(t, e.do("POST", "/v1/prelogin", "", body, "Sec-Fetch-Site", "cross-site"), 403)
	mustStatus(t, e.do("POST", "/v1/prelogin", "", body), 200)
	mustStatus(t, e.do("GET", "/v1/info", "", nil, "Sec-Fetch-Site", "none"), 200)
}

// Wrong sign-ins from many /64s of one /48 lock that /48, and nobody else.
func TestSignInSiteLock(t *testing.T) {
	e := newEnv(t, proxied)
	e.xff = "198.51.100.200"
	a := e.register("alice")
	e.app.Limits.SignInNet = newLooseLimiter()
	e.app.Limits.SignInNetFail.Threshold = 20 // stands in for 200
	body := func(key []byte) map[string]any {
		return map[string]any{"username": "alice", "authKey": b64(key), "deviceName": "x", "platform": "macos"}
	}
	for i := range 20 {
		mustStatus(t, e.do("POST", "/v1/sessions", "", body(randBytes(32)), "X-Forwarded-For", fmt.Sprintf("2001:db8:7:%x::1", i)), 401)
	}
	mustStatus(t, e.do("POST", "/v1/sessions", "", body(a.AuthKey), "X-Forwarded-For", "2001:db8:7:ffff::1"), 429)
	mustStatus(t, e.do("POST", "/v1/sessions", "", body(a.AuthKey), "X-Forwarded-For", "2001:db8:8::1"), 200)
}

// A stolen token without the passphrase can't use up its owner's passphrase changes.
func TestStolenTokenSparesOwner(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	stolen := e.signIn(a, "Stolen")
	body := func(key []byte) map[string]any {
		return map[string]any{"authKey": b64(key), "newAuthKey": b64(randBytes(32)),
			"kdf":    map[string]any{"salt": b64(randBytes(16)), "memory": 65536, "iterations": 3},
			"bundle": map[string]any{"nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(64))}}
	}
	for range 5 {
		mustStatus(t, e.do("POST", "/v1/account/passphrase", stolen.Token, body(randBytes(32))), 401)
	}
	mustStatus(t, e.do("POST", "/v1/account/passphrase", stolen.Token, body(a.AuthKey)), 429)
	mustStatus(t, e.do("POST", "/v1/account/passphrase", a.Token, body(a.AuthKey)), 200)
	mustStatus(t, e.do("GET", "/v1/devices", stolen.Token, nil), 401)
}

// Wrong codes with the right password lock authenticator codes whatever the
// address; recovery codes still work.
func TestAdminCodeLock(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.AdminNetworks = []string{"0.0.0.0/0", "::/0"} })
	_, secret, codes := e.setup()
	e.app.Config.Update(func(c *config.Config) { c.TrustedProxies = []string{"127.0.0.1"} })
	e.app.Limits.AdminFailUser.Threshold = 1000
	for i := range 10 {
		if r := e.signInFrom(fmt.Sprintf("203.0.113.%d", i), adminUser, adminPass, "000000"); r.Status == http.StatusSeeOther {
			t.Skip("000000 was the code")
		}
	}
	e.clock.Advance(31 * time.Second)
	if r := e.signInFrom("198.51.100.7", adminUser, adminPass, totp.Code(secret, e.clock.Now())); r.Status == http.StatusSeeOther {
		t.Fatal("authenticator codes aren't locked")
	}
	mustStatus(t, e.signInFrom("198.51.100.7", adminUser, adminPass, codes[0]), http.StatusSeeOther)
	log, _ := e.app.Store.SignIns(context.Background(), 100)
	if !strings.Contains(fmt.Sprint(log), "right password, wrong code") {
		t.Fatal("not in the sign-in log")
	}
	// A name that isn't the admin's isn't written down.
	e.signInFrom("198.51.100.8", "my secret password", "x", "000000")
	log, _ = e.app.Store.SignIns(context.Background(), 100)
	if strings.Contains(fmt.Sprint(log), "my secret") {
		t.Fatal("a mistyped username was logged")
	}
}

// A browser that has signed in before isn't locked out by others at its address.
func TestKnownBrowserNotLockedOut(t *testing.T) {
	e := newEnv(t)
	known, secret, _ := e.setup()
	e.app.Limits.AdminIP = newLooseLimiter()
	mustStatus(t, known.post("/admin/logout", url.Values{"csrf": {known.csrf("/admin")}}), http.StatusSeeOther)
	signIn := func(b *browser, pass string) resp {
		r := b.get("/admin/login")
		return b.post("/admin/login", url.Values{"csrf": {csrfOf(t, r.Body)}, "username": {adminUser}, "password": {pass}, "code": {totp.Code(secret, e.clock.Now())}})
	}
	for range 6 {
		signIn(e.browser(), "nope nope nope")
	}
	e.clock.Advance(31 * time.Second)
	if r := signIn(e.browser(), adminPass); !strings.Contains(string(r.Body), "Too many attempts") {
		t.Fatalf("address not locked: %d", r.Status)
	}
	mustStatus(t, signIn(known, adminPass), http.StatusSeeOther)
	// A made-up cookie doesn't count as known.
	fake := e.browser()
	u, _ := url.Parse(e.srv.URL)
	fake.client.Jar.SetCookies(u, []*http.Cookie{{Name: "__Host-saker-known", Value: strings.Repeat("a", 43) + "." + strings.Repeat("0", 64), Path: "/", Secure: true}})
	if r := signIn(fake, adminPass); !strings.Contains(string(r.Body), "Too many attempts") {
		t.Fatalf("a made-up cookie passed the lock: %d", r.Status)
	}
}

// Entering the password again, or the setup code, gives the browser new cookies: copies of the old ones gain nothing.
func TestCookiesRenewed(t *testing.T) {
	e := newEnv(t)
	u, _ := url.Parse(e.srv.URL)
	copyOf := func(b *browser) *browser {
		c := e.browser()
		jar, _ := cookiejar.New(nil)
		jar.SetCookies(u, b.client.Jar.Cookies(u))
		c.client.Jar = jar
		return c
	}
	b := e.browser()
	r := b.get("/admin/setup")
	thief := copyOf(b)
	mustStatus(t, b.post("/admin/setup/code", url.Values{"csrf": {csrfOf(t, r.Body)}, "code": {e.app.NewSetupCode()}}), http.StatusSeeOther)
	if r := thief.get("/admin/setup"); secretRE.Match(r.Body) {
		t.Fatal("the cookie from before the setup code carries on the setup")
	}
	if r := b.get("/admin/setup"); !secretRE.Match(r.Body) {
		t.Fatal("setup doesn't go on after the code")
	}

	admin, secret, _ := e.setup()
	thief = copyOf(admin)
	mustStatus(t, thief.get("/admin/users"), 200)
	e.clock.Advance(16 * time.Minute)
	mustStatus(t, admin.post("/admin/reauth", url.Values{"csrf": {admin.csrf("/admin/reauth")}, "next": {"/admin"}, "password": {adminPass},
		"code": {totp.Code(secret, e.clock.Now())}}), http.StatusSeeOther)
	mustStatus(t, admin.get("/admin/users"), 200)
	if r := thief.get("/admin/users"); r.Header.Get("Location") != "/admin/login" {
		t.Fatalf("the old cookie still works: %d", r.Status)
	}
}

// At its cap, an address's idle connection gives way to its new one, and
// connections whose request has stalled give way when every slot is taken.
func TestLimitListenerMakesRoom(t *testing.T) {
	f := newFakeListener()
	l := LimitListener(f, 3, 2, 3, nil).(*limitListener)
	defer l.Close()
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	next := func() net.Conn {
		t.Helper()
		select {
		case c := <-accepted:
			return c
		case <-time.After(2 * time.Second):
			t.Fatal("not let in")
			return nil
		}
	}
	idleClosed := f.dial("192.0.2.1")
	idle := next()
	l.ConnState(idle, http.StateActive)
	l.ConnState(idle, http.StateIdle)
	f.dial("192.0.2.1")
	l.ConnState(next(), http.StateActive)
	busyClosed := f.dial("192.0.2.1") // a third from an address that may have two
	busy := next()
	l.ConnState(busy, http.StateActive)
	if !idleClosed(time.Second) {
		t.Fatal("the idle connection wasn't closed")
	}
	refused := f.dial("192.0.2.1") // both are busy now
	if !refused(time.Second) {
		t.Fatal("over the cap with nothing idle, but let in")
	}
	f.dial("198.51.100.1")
	last := next()
	l.ConnState(last, http.StateActive)
	last.(*limitConn).moved.Store(time.Now().Add(-2 * stalledAfter).UnixNano())
	go f.dial("203.0.113.1") // every slot is taken; one has stalled
	next()
	if busyClosed(100 * time.Millisecond) {
		t.Fatal("a busy connection was closed")
	}
}

// Behind a proxy, one client's requests in progress are capped.
func TestInFlightPerClient(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { proxied(c); c.MaxConnections = 16 }) // 8 per client
	e.xff = "198.51.100.200"
	for range 8 {
		e.rawRequest("POST /v1/prelogin HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.5\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{")
	}
	time.Sleep(300 * time.Millisecond)
	mustStatus(t, e.do("GET", "/v1/info", "", nil, "X-Forwarded-For", "203.0.113.5"), 429)
	mustStatus(t, e.do("GET", "/v1/info", "", nil, "X-Forwarded-For", "192.0.2.5"), 200)
}

// Pruning removes only backups the server wrote, and a backup that wouldn't fit isn't begun.
func TestBackupPruneAndSpace(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.BackupKeep = 1 })
	ctx := context.Background()
	if err := e.app.Backups.SetPassphrase(ctx, "backup passphrase 1"); err != nil {
		t.Fatal(err)
	}
	first, err := e.app.Backups.RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(filepath.Dir(first), "saker-sync-29991231-000000.sksbak")
	os.WriteFile(planted, []byte("x"), 0o600)
	time.Sleep(1100 * time.Millisecond) // names are by the second
	second, err := e.app.Backups.RunOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]bool{first: false, second: true, planted: true} {
		if _, err := os.Stat(p); (err == nil) != want {
			t.Fatalf("%s: there %v, want %v", p, err == nil, want)
		}
	}
	e.app.Backups.DiskSpace = func(string) (uint64, uint64, error) { return 1 << 20, 100 << 30, nil }
	if _, err := e.app.Backups.RunOnce(ctx); err == nil || !strings.Contains(err.Error(), "free space") {
		t.Fatalf("backup on a full disk: %v", err)
	}
}

func TestStoreRevocationAndIDs(t *testing.T) {
	e := newEnv(t)
	ctx, st := context.Background(), e.app.Store
	a := e.register("alice")
	acc, _ := st.AccountByUsername(ctx, "alice")
	dev := func() store.NewDevice {
		return store.NewDevice{Name: "d", Platform: "macos", TokenHash: randBytes(32), Expires: time.Now().Add(time.Hour)}
	}
	// A sign-in or change checked against an old passphrase doesn't go through.
	if _, err := st.CreateSession(ctx, acc.ID, "old hash", dev()); !errors.Is(err, store.ErrStaleAuth) {
		t.Fatal(err)
	}
	if err := st.DeleteAccount(ctx, acc.ID, "old hash"); !errors.Is(err, store.ErrStaleAuth) {
		t.Fatal(err)
	}
	if err := st.DeleteSpace(ctx, acc.ID, "gone", "s"); !errors.Is(err, store.ErrSignedOut) {
		t.Fatal(err)
	}
	// Large deletions go in batches and leave the rest, and the total, right.
	for i := range 3 {
		var recs []any
		for j := range 400 {
			recs = append(recs, rec("big", "c", fmt.Sprintf("r%d-%d", i, j), 20))
		}
		mustStatus(t, e.do("POST", "/v1/records", a.Token, map[string]any{"records": recs}), 200)
	}
	before, _ := st.AccountByUsername(ctx, "alice")
	mustStatus(t, e.do("POST", "/v1/records", a.Token, map[string]any{"records": []any{rec("keep", "c", "x", 20)}}), 200)
	with, _ := st.AccountByUsername(ctx, "alice")
	mustStatus(t, e.do("DELETE", "/v1/spaces/big", a.Token, nil), 204)
	after, _ := st.AccountByUsername(ctx, "alice")
	if after.Bytes != with.Bytes-before.Bytes || after.Bytes == 0 {
		t.Fatalf("bytes: %d, then %d, then %d", before.Bytes, with.Bytes, after.Bytes)
	}
	// Ids aren't used again.
	if err := st.DeleteAccount(ctx, acc.ID, ""); err != nil {
		t.Fatal(err)
	}
	e.register("bob")
	if bob, _ := st.AccountByUsername(ctx, "bob"); bob.ID <= acc.ID {
		t.Fatalf("id %d after %d", bob.ID, acc.ID)
	}
	// The admin's password changes only from the one that was checked.
	e.setup()
	if err := st.SetAdminPassword(ctx, "old hash", "x", nil); !errors.Is(err, store.ErrStaleAuth) {
		t.Fatal(err)
	}
	if err := st.CreateAdminSession(ctx, store.AdminSession{IDHash: randBytes(32), CSRF: randBytes(32)}, "old hash"); !errors.Is(err, store.ErrStaleAuth) {
		t.Fatal(err)
	}
}

// API failures can't push the admin's sign-ins out of the log or fill the disk.
func TestSignInLogBounded(t *testing.T) {
	e := newEnv(t)
	ctx, st := context.Background(), e.app.Store
	st.LogSignIn(ctx, "admin sign-in", "192.0.2.1", "owner", "ok")
	for range 300 {
		st.LogSignIn(ctx, "api sign-in", "192.0.2.2", "x", "wrong")
	}
	log, err := st.SignIns(ctx, 50)
	if err != nil || len(log) != 51 || log[50].Username != "owner" {
		t.Fatalf("%d entries, %v", len(log), err)
	}
}

// A flood of requests doesn't fill the log, and made-up methods aren't written out.
func TestAnonymousLogBounded(t *testing.T) {
	e := newEnv(t)
	buf := &syncBuffer{}
	e.app.Log = newTestLogger(buf)
	e.do(strings.Repeat("A", 5000), "/x", "", nil)
	for range 400 {
		e.do("GET", "/x", "", nil)
	}
	if s := buf.String(); strings.Contains(s, "AAAA") || strings.Count(s, "\n") > 300 {
		t.Fatalf("%d lines, %d bytes", strings.Count(s, "\n"), len(s))
	}
}

// Folder names with characters that mean something in a URI hold the database.
func TestDataFolderName(t *testing.T) {
	names := []string{"a#b", "a%41b"}
	if runtime.GOOS != "windows" {
		names = append(names, "a?b")
	}
	for _, n := range names {
		dir := filepath.Join(t.TempDir(), n)
		if err := mkdir(dir); err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(filepath.Join(dir, DBFile))
		if err != nil {
			t.Fatal(n, err)
		}
		st.Close()
		if b, err := os.ReadFile(filepath.Join(dir, DBFile)); err != nil || !bytes.HasPrefix(b, []byte("SQLite format 3")) {
			t.Fatalf("%s: the database is somewhere else (%v)", n, err)
		}
	}
}

// An empty forwarding header is still a sign of a proxy.
func TestEmptyForwardHeader(t *testing.T) {
	e := newEnv(t)
	if c := adminRequest(t, e, "127.0.0.1:5000", "X-Forwarded-For", ""); c != http.StatusForbidden {
		t.Fatalf("%d", c)
	}
}

// More Argon2 work than can wait is refused at once.
func TestArgonQueueBounded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	busy := make(chan bool, 100)
	for range 100 {
		go func() {
			_, err := cryptoutil.HashPassword(ctx, cryptoutil.AdminSessionPool, []byte("x"), cryptoutil.AdminParams)
			busy <- errors.Is(err, cryptoutil.ErrBusy)
		}()
	}
	n := 0
	for range 100 {
		if <-busy {
			n++
		}
	}
	if n == 0 {
		t.Fatal("nothing was refused")
	}
}

// Nothing after a chunked request is answered: a proxy may have taken it for the request's body.
func TestChunkedClosesConnection(t *testing.T) {
	e := newEnv(t)
	c, err := tls.Dial("tcp", strings.TrimPrefix(e.srv.URL, "https://"), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "POST /v1/prelogin HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /v1/info HTTP/1.1\r\nHost: x\r\n\r\n")
	b, _ := io.ReadAll(c)
	if n := strings.Count(string(b), "HTTP/1.1 "); n != 1 || !strings.Contains(string(b), "Connection: close") {
		t.Fatalf("%d answers: %s", n, b)
	}
}

// An account deletion that was interrupted is finished by the next clean-up.
func TestInterruptedDeletionFinishes(t *testing.T) {
	e := newEnv(t)
	ctx, st := context.Background(), e.app.Store
	a := e.register("alice")
	mustStatus(t, e.do("POST", "/v1/records", a.Token, map[string]any{"records": []any{rec("s", "c", "x", 20)}}), 200)
	acc, _ := st.AccountByUsername(ctx, "alice")
	// As a crash after the first step leaves it.
	st.SetLocked(ctx, acc.ID, true)
	st.SetMeta(ctx, fmt.Sprintf("accounts.deleting.%d", acc.ID), "")
	for range 2 {
		if _, err := st.Purge(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.AccountByUsername(ctx, "alice"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("still there: %v", err)
	}
	if v, err := st.Meta(ctx, fmt.Sprintf("accounts.deleting.%d", acc.ID)); v != "" {
		t.Fatal(v, err)
	}
	e.register("alice")
}

// A new authenticator can be confirmed in a session older than the re-entry window, for a while;
// a password change needs a recent re-entry.
func TestOldSessionSecurityChanges(t *testing.T) {
	e := newEnv(t)
	b, secret, codes := e.setup()
	e.clock.Advance(20 * time.Minute)
	csrf := b.csrf("/admin/security")
	if r := b.post("/admin/security/password", url.Values{"csrf": {csrf}, "current": {adminPass}, "password": {"another long password 1"}, "confirm": {"another long password 1"}}); !strings.HasPrefix(r.Header.Get("Location"), "/admin/reauth") {
		t.Fatalf("password change without re-entry: %d %s", r.Status, r.Header.Get("Location"))
	}
	start := func(code string) []byte {
		r := b.post("/admin/security/totp/new", url.Values{"csrf": {csrf}, "current": {adminPass}, "code": {code}})
		mustStatus(t, r, 200)
		return secretOf(t, r.Body)
	}
	stale := start(totp.Code(secret, e.clock.Now()))
	e.clock.Advance(16 * time.Minute)
	confirm := func(s []byte) resp {
		return b.post("/admin/security/totp", url.Values{"csrf": {csrf}, "code": {totp.Code(s, e.clock.Now())}})
	}
	if r := confirm(stale); !strings.Contains(string(r.Body), "Start again") {
		t.Fatalf("an old new authenticator was accepted: %d", r.Status)
	}
	mustStatus(t, confirm(start(codes[0])), http.StatusSeeOther)
}

// Saving proxy mode doesn't cut the admin off before the restart.
func TestProxyModeWaitsForRestart(t *testing.T) {
	e := newEnv(t)
	e.app.Serving(e.app.Config.Get())
	b, _, _ := e.setup()
	if err := e.app.Config.Update(func(c *config.Config) { c.TLS, c.TrustedProxies = config.TLSProxy, []string{"192.168.77.1"} }); err != nil {
		t.Fatal(err)
	}
	mustStatus(t, b.get("/admin"), 200)
	e.app.Serving(e.app.Config.Get()) // as the restart does
	mustStatus(t, b.get("/admin"), 403)
}
