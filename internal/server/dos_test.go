package server

// Regression tests for the availability findings of the security review of
// 2026-12-16.

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/admin"
	"github.com/Nebyular/saker-sync-server/internal/api"
	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
	"github.com/Nebyular/saker-sync-server/internal/totp"
)

func proxied(c *config.Config) { c.TrustedProxies = []string{"127.0.0.1/32"} }

// Finding 2: bad tokens from one address (a NAT, an IPv6 /64) don't lock out a
// valid token from the same address; the bad requests themselves are refused.
func TestBadTokenLockSparesValidTokens(t *testing.T) {
	e := newEnv(t, proxied)
	e.xff = "198.51.100.200" // the proxy names a client; requests below name their own
	alice := e.register("alice")
	for range 20 {
		mustStatus(t, e.do("GET", "/v1/devices", "", nil, "X-Forwarded-For", "2001:db8:1:1::bad"), 401)
	}
	mustStatus(t, e.do("GET", "/v1/devices", "", nil, "X-Forwarded-For", "2001:db8:1:1::bad"), 429)
	mustStatus(t, e.do("GET", "/v1/devices", "", nil, "X-Forwarded-For", "2001:db8:1:1::a11c"), 429)
	mustStatus(t, e.do("GET", "/v1/devices", alice.Token, nil, "X-Forwarded-For", "2001:db8:1:1::a11c"), 200)
	// A well-formed but unknown token is refused like a missing one.
	mustStatus(t, e.do("GET", "/v1/devices", cryptoutil.NewToken(), nil, "X-Forwarded-For", "2001:db8:1:1::a11c"), 429)
}

// Finding 1: flooding the bad-token table from many /64s (each in its own /48)
// leaves addresses it never saw unaffected; the flooders' own locks stay.
func TestBadTokenTableFlood(t *testing.T) {
	e := newEnv(t, proxied)
	e.xff = "198.51.100.200" // the proxy names a client; requests below name their own
	alice := e.register("alice")
	e.app.Limits.BadTokenIP.MaxKeys = 300 // stands in for 50,000
	e.app.Limits.BadTokenNet.MaxKeys = 300
	for range 20 {
		e.do("GET", "/v1/devices", "", nil, "X-Forwarded-For", "2001:db8:dead::1")
	}
	for i := range 1000 {
		e.do("GET", "/v1/devices", "", nil, "X-Forwarded-For", fmt.Sprintf("2001:db8:%x::1", 0x1000+i))
	}
	mustStatus(t, e.do("GET", "/v1/devices", alice.Token, nil, "X-Forwarded-For", "2001:db8:eeee:eeee::1"), 200)
	mustStatus(t, e.do("GET", "/v1/devices", "", nil, "X-Forwarded-For", "2001:db8:eeee:eeee::1"), 401)
	mustStatus(t, e.do("GET", "/v1/devices", alice.Token, nil, "X-Forwarded-For", "203.0.113.9"), 200)
	mustStatus(t, e.do("GET", "/v1/devices", "", nil, "X-Forwarded-For", "2001:db8:dead::1"), 429)
}

// Finding 1: one /48 can't fill the per-/64 table: after 200 failures the whole
// /48 is refused, except for valid tokens.
func TestBadTokenSiteLock(t *testing.T) {
	e := newEnv(t, proxied)
	e.xff = "198.51.100.200" // the proxy names a client; requests below name their own
	alice := e.register("alice")
	for i := range 200 {
		mustStatus(t, e.do("GET", "/v1/devices", "", nil, "X-Forwarded-For", fmt.Sprintf("2001:db8:7:%x::1", i)), 401)
	}
	mustStatus(t, e.do("GET", "/v1/devices", "", nil, "X-Forwarded-For", "2001:db8:7:ffff::1"), 429)
	mustStatus(t, e.do("GET", "/v1/devices", alice.Token, nil, "X-Forwarded-For", "2001:db8:7:ffff::1"), 200)
	mustStatus(t, e.do("GET", "/v1/devices", "", nil, "X-Forwarded-For", "2001:db8:8::1"), 401)
}

// Finding 3: one address can't hold every connection slot: past its share its
// connections are closed at once, while other addresses (and exempt ones, such
// as a trusted proxy) still get in.
func TestLimitListenerPerAddress(t *testing.T) {
	if PerAddressConnections(1024) != 64 || PerAddressConnections(10) != 8 {
		t.Fatal("per-address share")
	}
	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	run := func(exempt func(netip.Addr) bool, addr string, n int) (open int) {
		t.Helper()
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			t.Fatal(err)
		}
		l := LimitListener(ln, 10, 3, 10, exempt)
		defer l.Close()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer c.Close()
			}
		}()
		var conns []net.Conn
		defer func() {
			for _, c := range conns {
				c.Close()
			}
		}()
		for range n {
			c, err := net.Dial("tcp", net.JoinHostPort(addr, fmt.Sprint(port)))
			if err != nil {
				t.Fatal(err)
			}
			conns = append(conns, c)
		}
		for _, c := range conns {
			c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			if _, err := c.Read(make([]byte, 1)); err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					open++ // still open: accepted
				}
			}
		}
		// Another address still gets in.
		if addr == "127.0.0.1" {
			c, err := net.Dial("tcp", net.JoinHostPort("::1", fmt.Sprint(port)))
			if err != nil {
				t.Skip("no IPv6 loopback")
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			if _, err := c.Read(make([]byte, 1)); err == nil || !err.(net.Error).Timeout() {
				t.Fatalf("another address refused: %v", err)
			}
		}
		return open
	}
	if n := run(nil, "127.0.0.1", 6); n != 3 {
		t.Fatalf("%d of 6 connections from one address kept open, want 3", n)
	}
	if n := run(func(netip.Addr) bool { return true }, "127.0.0.1", 6); n != 6 {
		t.Fatalf("exempt address: %d of 6 kept open", n)
	}
}

// slowUpload starts a request whose body (of undeclared size) arrives only when
// the returned function is called, holding the server's reservation until then.
func (e *env) slowUpload(method, path, token string) (finish func() int) {
	pr, pw := io.Pipe()
	req, _ := http.NewRequest(method, e.srv.URL+path, pr)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	e.t.Cleanup(func() { pw.Close() })
	done := make(chan int, 1)
	go func() {
		res, err := e.srv.Client().Do(req)
		if err != nil {
			done <- -1
			return
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		done <- res.StatusCode
	}()
	return func() int {
		json.NewEncoder(pw).Encode(oneRecord)
		pw.Close()
		return <-done
	}
}

func setGate(t *testing.T, budget, anon int64, perAccount int) {
	oldB, oldA, oldP, oldW := api.BodyBudget, api.AnonBodyBudget, api.WritesPerAccount, api.GateWait
	api.BodyBudget, api.AnonBodyBudget, api.WritesPerAccount, api.GateWait = budget, anon, perAccount, 300*time.Millisecond
	t.Cleanup(func() {
		api.BodyBudget, api.AnonBodyBudget, api.WritesPerAccount, api.GateWait = oldB, oldA, oldP, oldW
	})
}

var oneRecord = map[string]any{"records": []any{rec("s", "c", "x", 32)}}

// Finding 4: one account's parallel uploads are capped, and so is the memory of
// all bodies being processed, so one account can't exhaust the server's memory.
func TestWriteConcurrencyPerAccount(t *testing.T) {
	setGate(t, 1<<30, 4<<20, 4)
	e := newEnv(t)
	alice, bob := e.register("alice"), e.register("bob")
	var finish []func() int
	for range 4 {
		finish = append(finish, e.slowUpload("POST", "/v1/records", alice.Token))
	}
	time.Sleep(500 * time.Millisecond) // let them reach the server
	r := e.do("POST", "/v1/records", alice.Token, oneRecord)
	mustStatus(t, r, 429)
	if r.Header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	mustStatus(t, e.do("POST", "/v1/records", bob.Token, oneRecord), 200)
	for _, f := range finish {
		if s := f(); s != 200 {
			t.Fatalf("held upload: %d", s)
		}
	}
	mustStatus(t, e.do("POST", "/v1/records", alice.Token, oneRecord), 200)
}

// paddedBatch is a valid one-record batch padded with pad bytes of whitespace.
func paddedBatch(pad int) (head, tail []byte) {
	j, _ := json.Marshal(rec("s", "c", fmt.Sprintf("p%d", pad), 32))
	head = append([]byte(`{"bundleRevision":1,"records":[`), j...)
	head = append(head, ']')
	head = append(head, bytes.Repeat([]byte(" "), pad)...)
	return head, []byte("}")
}

// pipeUpload starts a request and sends head of its body at once; the rest
// arrives when the returned function is called.
func (e *env) pipeUpload(path, token string, head []byte) (finish func(tail []byte) int) {
	pr, pw := io.Pipe()
	req, _ := http.NewRequest("POST", e.srv.URL+path, pr)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	e.t.Cleanup(func() { pw.Close() })
	done := make(chan int, 1)
	go func() {
		res, err := e.srv.Client().Do(req)
		if err != nil {
			done <- -1
			return
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		done <- res.StatusCode
	}()
	go pw.Write(head)
	return func(tail []byte) int {
		pw.Write(tail)
		pw.Close()
		return <-done
	}
}

// Finding 4: the memory of bodies being processed is bounded; bodies count
// what has arrived.
func TestWriteBodyBudget(t *testing.T) {
	setGate(t, 1<<20, 4<<20, 4)
	e := newEnv(t)
	alice, bob := e.register("alice"), e.register("bob")
	head, tail := paddedBatch(700 << 10)
	held := e.pipeUpload("/v1/records", alice.Token, head)
	time.Sleep(500 * time.Millisecond)
	big, bigTail := paddedBatch(500 << 10)
	r := e.do("POST", "/v1/records", bob.Token, append(big, bigTail...))
	mustStatus(t, r, 503)
	if r.Header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	mustStatus(t, e.do("POST", "/v1/records", bob.Token, oneRecord), 200) // small bodies still fit
	if s := held(tail); s != 200 {
		t.Fatalf("held upload: %d", s)
	}
	mustStatus(t, e.do("POST", "/v1/records", bob.Token, append(big, bigTail...)), 200)
}

// rawRequest opens an HTTP/1.1 connection with a small receive buffer and
// sends text on it, without reading the answer.
func (e *env) rawRequest(text string) *tls.Conn {
	e.t.Helper()
	raw, err := net.Dial("tcp", e.srv.Listener.Addr().String())
	if err != nil {
		e.t.Fatal(err)
	}
	raw.(*net.TCPConn).SetReadBuffer(4096)
	c := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if _, err := io.WriteString(c, text); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { c.Close() })
	return c
}

// closedWithin reports whether the server answers or closes c within d.
func closedWithin(c *tls.Conn, d time.Duration) bool {
	c.SetReadDeadline(time.Now().Add(d))
	_, err := io.Copy(io.Discard, c)
	var ne net.Error
	return !(errors.As(err, &ne) && ne.Timeout())
}

// Review finding 2: clients that declare large bodies and send them slowly
// hold no memory others need, and are cut off when they fall below the
// minimum rate.
func TestSlowSendersHoldNothing(t *testing.T) {
	setGate(t, 2<<20, 1<<20, 4)
	e := newEnv(t)
	e.app.Limits.AccountsIP = newLooseLimiter()
	alice, bob, carol := e.register("alice"), e.register("bob"), e.register("carol")
	var conns []*tls.Conn
	for range 8 {
		conns = append(conns, e.rawRequest("POST /v2/accounts HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 1048576\r\n\r\n{"))
	}
	for _, a := range []account{alice, bob} {
		for range 4 {
			conns = append(conns, e.rawRequest("POST /v1/records HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nAuthorization: Bearer "+
				a.Token+"\r\nContent-Length: 4194304\r\n\r\n{"))
		}
	}
	time.Sleep(500 * time.Millisecond)
	mustStatus(t, e.do("POST", "/v2/accounts", "", newAccountBody("dave", e.invite(), randBytes(32))), 201)
	mustStatus(t, e.do("POST", "/v1/records", carol.Token, oneRecord), 200)

	// A sender below the minimum rate loses its request.
	oldR, oldG := api.MinTransferRate, api.TransferGrace
	api.MinTransferRate, api.TransferGrace = 1<<40, 500*time.Millisecond
	t.Cleanup(func() { api.MinTransferRate, api.TransferGrace = oldR, oldG })
	c := e.rawRequest("POST /v1/records HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nAuthorization: Bearer " +
		carol.Token + "\r\nContent-Length: 4194304\r\n\r\n{")
	if !closedWithin(c, 3*time.Second) {
		t.Fatal("a stalled upload was kept past its deadline")
	}
}

// Account creation needs no token, so its bodies have their own small budget:
// anonymous clients can't use up the memory accounts write with.
func TestAnonymousBodyBudget(t *testing.T) {
	setGate(t, 8<<20, 1<<20, 4)
	e := newEnv(t)
	e.app.Limits.AccountsIP = newLooseLimiter()
	alice := e.register("alice")
	// 900 KiB of an account-creation body, sent and held.
	c := e.rawRequest("POST /v2/accounts HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 1048000\r\n\r\n{" +
		strings.Repeat(" ", 900<<10))
	time.Sleep(500 * time.Millisecond)
	bob := newAccountBody("bob", e.invite(), randBytes(32))
	e.addCreateProof(bob)
	body, _ := json.Marshal(bob)
	padded := append(bytes.Repeat([]byte(" "), 300<<10), body...)
	mustStatus(t, e.do("POST", "/v2/accounts", "", padded), 429) // over this network's share
	mustStatus(t, e.do("POST", "/v1/records", alice.Token, oneRecord), 200)
	c.Close()
	time.Sleep(200 * time.Millisecond)
	mustStatus(t, e.do("POST", "/v2/accounts", "", padded), 201)
}

// Review finding 1: record pages being sent are bounded per account and in
// all, and a client that doesn't take its page is cut off.
func TestReadMemoryBounded(t *testing.T) {
	setGate(t, 64<<20, 4<<20, 4)
	oldB, oldR := api.ResponseBudget, api.ReadsPerAccount
	t.Cleanup(func() { api.ResponseBudget, api.ReadsPerAccount = oldB, oldR })
	api.ResponseBudget, api.ReadsPerAccount = 16<<20, 1
	e := newEnv(t)
	alice, bob, carol := e.register("alice"), e.register("bob"), e.register("carol")
	mustStatus(t, e.do("POST", "/v1/records", carol.Token, map[string]any{"records": []any{rec("s", "c", "x", 200<<10)}}), 200)
	for b := range 3 {
		var recs []any
		for i := range 10 {
			recs = append(recs, rec("s", "c", fmt.Sprintf("r%d-%d", b, i), 240<<10))
		}
		mustStatus(t, e.do("POST", "/v1/records", alice.Token, map[string]any{"records": recs}), 200)
	}
	get := "GET /v1/records?since=0 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + alice.Token + "\r\n\r\n"
	stalled := e.rawRequest(get) // a page of almost 4 MiB that is never read
	time.Sleep(500 * time.Millisecond)
	mustStatus(t, e.do("GET", "/v1/records?since=0", alice.Token, nil), 429) // the account's one read is in use
	api.ReadsPerAccount = 2
	mustStatus(t, e.do("GET", "/v1/records?since=0", alice.Token, nil), 429) // one such page is over an account's share
	api.ResponseBudget = 4 << 20                                             // smaller than what alice holds
	mustStatus(t, e.do("GET", "/v1/records?since=0", carol.Token, nil), 503)
	api.ResponseBudget = 16 << 20
	mustStatus(t, e.do("GET", "/v1/records?since=0", bob.Token, nil), 200) // small pages fit
	stalled.Close()
	time.Sleep(200 * time.Millisecond)
	mustStatus(t, e.do("GET", "/v1/records?since=0", alice.Token, nil), 200)

	// A reader below the minimum rate is cut off and its memory released.
	oldRate, oldG := api.MinTransferRate, api.TransferGrace
	api.MinTransferRate, api.TransferGrace = 1<<40, 500*time.Millisecond
	t.Cleanup(func() { api.MinTransferRate, api.TransferGrace = oldRate, oldG })
	stalled = e.rawRequest(get)
	time.Sleep(time.Second)
	api.TransferGrace = 10 * time.Second
	// The cut-off frees the page once the write deadline passes; under a loaded test run that can take a few
	// seconds, so wait for it rather than sleeping a fixed time.
	deadline := time.Now().Add(10 * time.Second)
	for {
		r := e.do("GET", "/v1/records?since=0", alice.Token, nil)
		if r.Status == 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stalled reader's page was never released: %d %s", r.Status, r.Body)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// adminOnInternet sets up the admin, then opens the admin app to every address
// behind a trusted proxy on loopback, so tests can pick client addresses.
func adminOnInternet(t *testing.T) (*env, []byte) {
	e := newEnv(t, func(c *config.Config) { c.AdminNetworks = []string{"0.0.0.0/0", "::/0"} })
	_, secret, _ := e.setup()
	e.app.Config.Update(func(c *config.Config) { c.TrustedProxies = []string{"127.0.0.1"} })
	old := admin.SlowDown
	admin.SlowDown = 300 * time.Millisecond
	t.Cleanup(func() { admin.SlowDown = old })
	return e, secret
}

// signInFrom posts the admin sign-in form from ip.
func (e *env) signInFrom(ip, username, password, code string) resp {
	b := e.browser()
	r := b.getFrom(ip, "/admin/login")
	return b.post("/admin/login", url.Values{"csrf": {csrfOf(e.t, r.Body)}, "username": {username}, "password": {password}, "code": {code}},
		"X-Forwarded-For", ip)
}

func (b *browser) getFrom(ip, path string) resp {
	b.e.t.Helper()
	req, _ := http.NewRequest("GET", b.e.srv.URL+path, nil)
	req.Header.Set("X-Forwarded-For", ip)
	res, err := b.client.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, body}
}

// Finding 5: failures for the admin's username from other addresses only slow
// the real admin down; they don't lock the admin out.
func TestAdminUsernameNoLockout(t *testing.T) {
	e, secret := adminOnInternet(t)
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		for range 5 {
			e.signInFrom(ip, "OWNER", "guess guess guess", "000000")
		}
	}
	e.clock.Advance(31 * time.Second)
	t0 := time.Now()
	r := e.signInFrom("198.51.100.7", adminUser, adminPass, totp.Code(secret, e.clock.Now()))
	if r.Status != http.StatusSeeOther || r.Header.Get("Location") != "/admin" {
		t.Fatalf("admin locked out by failures elsewhere: %d %s", r.Status, truncate(r.Body))
	}
	if d := time.Since(t0); d < admin.SlowDown {
		t.Fatalf("no slow-down for a username under attack (%v)", d)
	}
	// The attacking addresses themselves are locked out.
	e.clock.Advance(31 * time.Second)
	r = e.signInFrom("203.0.113.1", adminUser, adminPass, totp.Code(secret, e.clock.Now()))
	if !strings.Contains(string(r.Body), "Too many attempts") {
		t.Fatalf("attacking address not locked: %d", r.Status)
	}
}

// Finding 5 (and 1): filling the admin failure tables doesn't lock out the admin.
func TestAdminTableFill(t *testing.T) {
	e, secret := adminOnInternet(t)
	e.app.Limits.AdminFailUser.MaxKeys = 5 // stands in for 50,000
	e.app.Limits.AdminFailIP.MaxKeys = 5
	for i := range 7 {
		e.signInFrom(fmt.Sprintf("2001:db8:0:%x::1", i), fmt.Sprintf("rand%x", i), "x", "000000")
	}
	e.clock.Advance(31 * time.Second)
	r := e.signInFrom("198.51.100.7", adminUser, adminPass, totp.Code(secret, e.clock.Now()))
	if r.Status != http.StatusSeeOther {
		t.Fatalf("admin refused after the tables filled: %d %s", r.Status, truncate(r.Body))
	}
}

// Finding 5: concurrent sign-ins from one address can't all pass the lockout
// before any failure is counted.
func TestAdminConcurrentAttempts(t *testing.T) {
	e, _ := adminOnInternet(t)
	e.app.Limits.AdminIP = newLooseLimiter()
	var wg sync.WaitGroup
	var mu sync.Mutex
	checked := 0
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := e.signInFrom("203.0.113.50", adminUser, "guess guess guess", "000000")
			if strings.Contains(string(r.Body), "is wrong") {
				mu.Lock()
				checked++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if checked > 5 {
		t.Fatalf("%d concurrent guesses checked; the lockout allows 5", checked)
	}
}

// Finding 5: the password change honours the address lockout.
func TestAdminPasswordChangeLockout(t *testing.T) {
	e := newEnv(t)
	_, secret, _ := e.setup()
	b := e.login(secret)
	csrf := b.csrf("/admin/security")
	change := func(cur string) resp {
		return b.post("/admin/security/password", url.Values{"csrf": {csrf}, "current": {cur}, "password": {"another long password"}, "confirm": {"another long password"}})
	}
	wrong := func() {
		t.Helper()
		if r := change("wrong wrong wrong"); !strings.Contains(string(r.Body), "current password is wrong") {
			t.Fatalf("%d %s", r.Status, truncate(r.Body))
		}
	}
	// A correct change clears the address's failures; it doesn't count as one.
	for range 4 {
		wrong()
	}
	mustStatus(t, change(adminPass), http.StatusSeeOther)
	csrf = b.csrf("/admin/security")
	for range 5 {
		wrong()
	}
	if r := change("wrong wrong wrong"); !strings.Contains(string(r.Body), "Too many attempts") {
		t.Fatalf("password change ignores the lockout: %d %s", r.Status, truncate(r.Body))
	}
	if r := change("another long password"); !strings.Contains(string(r.Body), "Too many attempts") {
		t.Fatalf("locked address changed the password: %d", r.Status)
	}
}

// Concurrent API sign-ins from one address can't pass the lockouts before any
// failure is counted: per username and address (10), and per address (20).
func TestSignInConcurrentAttempts(t *testing.T) {
	e := newEnv(t, proxied)
	e.xff = "198.51.100.200" // the proxy names a client; requests below name their own
	e.app.Limits.SignInIP = newLooseLimiter()
	a := e.register("alice")
	try := func(n int, ip string, username func(int) string) (checked int) {
		var wg sync.WaitGroup
		var mu sync.Mutex
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := e.do("POST", "/v1/sessions", "", map[string]any{"username": username(i), "authKey": b64(randBytes(32)), "deviceName": "x", "platform": "macos"},
					"X-Forwarded-For", ip)
				if r.Status == http.StatusUnauthorized {
					mu.Lock()
					checked++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		return checked
	}
	if n := try(30, "198.51.100.1", func(int) string { return "alice" }); n > 10 {
		t.Fatalf("%d concurrent guesses for one username checked; the lockout allows 10", n)
	}
	if n := try(40, "198.51.100.2", func(i int) string { return fmt.Sprintf("user%d", i) }); n > 20 {
		t.Fatalf("%d concurrent guesses from one address checked; the lockout allows 20", n)
	}
	// The owner, from another address, still gets in, and successes don't count as failures.
	right := map[string]any{"username": "alice", "authKey": b64(a.AuthKey), "deviceName": "x", "platform": "macos"}
	for range 12 {
		mustStatus(t, e.do("POST", "/v1/sessions", "", right, "X-Forwarded-For", "198.51.100.3"), 200)
	}
}

// fakeListener hands out pipe connections from chosen addresses.
type fakeListener struct {
	conns  chan net.Conn
	closed chan struct{}
}

type addrConn struct {
	net.Conn
	ra net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.ra }

func newFakeListener() *fakeListener {
	return &fakeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (f *fakeListener) Accept() (net.Conn, error) {
	select {
	case c := <-f.conns:
		return c, nil
	case <-f.closed:
		return nil, net.ErrClosed
	}
}
func (f *fakeListener) Close() error   { close(f.closed); return nil }
func (f *fakeListener) Addr() net.Addr { return &net.TCPAddr{} }

// dial offers a connection from ip; the far end reports when the listener closes it.
func (f *fakeListener) dial(ip string) (closed func(time.Duration) bool) {
	a, b := net.Pipe()
	f.conns <- addrConn{a, &net.TCPAddr{IP: net.ParseIP(ip), Port: 1}}
	return func(d time.Duration) bool {
		b.SetReadDeadline(time.Now().Add(d))
		_, err := b.Read(make([]byte, 1))
		var ne net.Error
		return !(errors.As(err, &ne) && ne.Timeout())
	}
}

// Review finding 3: neighbouring addresses (one IPv6 /48, one IPv4 /24) share
// a cap, so a few of them can't take every slot.
func TestLimitListenerPerNetwork(t *testing.T) {
	if PerNetworkConnections(1024) != 256 {
		t.Fatal("per-network share")
	}
	f := newFakeListener()
	l := LimitListener(f, 100, 2, 3, nil)
	defer l.Close()
	accepted := make(chan net.Conn, 100)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	for _, tc := range []struct {
		ips  []string
		kept int
	}{
		{[]string{"2001:db8:1:1::1", "2001:db8:1:1::2", "2001:db8:1:1::3"}, 2},                    // one /64: 2
		{[]string{"2001:db8:2:1::1", "2001:db8:2:2::1", "2001:db8:2:3::1", "2001:db8:2:4::1"}, 3}, // one /48: 3
		{[]string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"}, 3},                         // one /24: 3
		{[]string{"2001:db8:3::1", "198.51.100.1"}, 2},                                            // others still get in
	} {
		var closed []func(time.Duration) bool
		for _, ip := range tc.ips {
			closed = append(closed, f.dial(ip))
		}
		kept := 0
		for _, c := range closed {
			if !c(200 * time.Millisecond) {
				kept++
			}
		}
		if kept != tc.kept {
			t.Fatalf("%v: %d kept, want %d", tc.ips, kept, tc.kept)
		}
	}
}

// Review finding 3: when every slot is taken, a new client closes the
// longest-idle connection instead of waiting; busy connections are kept.
func TestLimitListenerEvictsIdle(t *testing.T) {
	f := newFakeListener()
	l := LimitListener(f, 3, 10, 10, nil).(*limitListener)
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
	var closed []func(time.Duration) bool
	var conns []net.Conn
	for i := range 3 {
		closed = append(closed, f.dial(fmt.Sprintf("192.0.2.%d", i+1)))
		conns = append(conns, <-accepted)
		l.ConnState(conns[i], http.StateActive)
	}
	// All busy: a fourth waits.
	go f.dial("198.51.100.1")
	select {
	case <-accepted:
		t.Fatal("a fourth connection got in while all were busy")
	case <-time.After(300 * time.Millisecond):
	}
	// Two go idle; the one idle longest is closed for the waiting client.
	l.ConnState(conns[1], http.StateIdle)
	time.Sleep(10 * time.Millisecond)
	l.ConnState(conns[2], http.StateIdle)
	go f.dial("198.51.100.2") // the next Accept evicts
	got := 0
	timeout := time.After(2 * time.Second)
	for got < 2 {
		select {
		case <-accepted:
			got++
		case <-timeout:
			t.Fatalf("waiting clients not let in (%d)", got)
		}
	}
	if !closed[1](time.Second) {
		t.Fatal("the longest-idle connection wasn't closed")
	}
	if closed[0](100 * time.Millisecond) {
		t.Fatal("a busy connection was closed")
	}
}

// Review finding 3, end to end: idle keep-alive connections holding every slot
// don't keep a new client out (over TLS, as the server runs).
func TestIdleConnectionsMakeRoom(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	l := LimitListener(srv.Listener, 3, 10, 10, nil)
	srv.Listener = l
	srv.Config.ConnState = l.(*limitListener).ConnState
	srv.StartTLS()
	defer srv.Close()
	client := func() *http.Client {
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.ForceAttemptHTTP2 = false
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}
	}
	for range 3 {
		c := client() // keeps its connection open, idle
		res, err := c.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
	}
	start := time.Now()
	res, err := client().Get(srv.URL)
	if err != nil {
		t.Fatalf("a new client was kept out by idle connections: %v", err)
	}
	res.Body.Close()
	if d := time.Since(start); d > newConnGrace/2 {
		t.Fatalf("the new client waited %v: idle connections weren't known", d)
	}
}
