package server

// Tests for the fixes from the security review (December 2026).

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
	"github.com/Nebyular/saker-sync-server/internal/ratelimit"
	"github.com/Nebyular/saker-sync-server/internal/store"
)

func tombstones(space string, from, n int) map[string]any {
	recs := make([]any, n)
	for i := range recs {
		recs[i] = tomb(space, "history", fmt.Sprintf("t%d", from+i))
	}
	return map[string]any{"records": recs}
}

// H1: every row, tombstones included, is charged against the account, and purging releases it.
func TestRowOverheadQuota(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Limits.AccountBytes = 200 << 10 })
	a := e.register("alice")
	ctx := context.Background()
	mustStatus(t, e.do("POST", "/v1/records", a.Token, tombstones("s", 0, 500)), 200)
	acc, _ := e.app.Store.AccountByUsername(ctx, "alice")
	if acc.Bytes < 500*store.RowOverhead {
		t.Fatalf("500 tombstones charged %d bytes", acc.Bytes)
	}
	// Another 500 would pass 200 KiB.
	if r := e.do("POST", "/v1/records", a.Token, tombstones("s", 500, 500)); r.Status != 413 {
		t.Fatalf("tombstones over the quota: %d", r.Status)
	}
	// Purging old tombstones gives the space back.
	e.app.Store.SetClock(func() time.Time { return time.Now().Add(181 * 24 * time.Hour) })
	if _, err := e.app.Store.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	e.app.Store.SetClock(time.Now)
	acc, _ = e.app.Store.AccountByUsername(ctx, "alice")
	if acc.Bytes != 0 {
		t.Fatalf("bytes after purge: %d", acc.Bytes)
	}
	mustStatus(t, e.do("POST", "/v1/records", a.Token, tombstones("s", 500, 500)), 200)
}

func TestDeletedSpaceAndDeviceCaps(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	ctx := context.Background()
	acc, _ := e.app.Store.AccountByUsername(ctx, "alice")
	for i := 0; i < store.MaxDeletedSpaces-1; i++ {
		if err := e.app.Store.DeleteSpace(ctx, acc.ID, a.Device, fmt.Sprintf("sp%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	mustStatus(t, e.do("DELETE", "/v1/spaces/last-one", a.Token, nil), 204)
	mustStatus(t, e.do("DELETE", "/v1/spaces/last-one", a.Token, nil), 204) // already deleted: no new marker
	if r := e.do("DELETE", "/v1/spaces/one-too-many", a.Token, nil); r.Status != 403 {
		t.Fatalf("deleted-space cap: %d", r.Status)
	}

	for i := 1; i < store.MaxDevices; i++ {
		if _, err := e.app.Store.CreateSession(ctx, acc.ID, acc.AuthHash, store.NewDevice{Name: "d", Platform: "macos",
			TokenHash: cryptoutil.SHA256(cryptoutil.NewToken()), Expires: time.Now().Add(time.Hour)}); err != nil {
			t.Fatalf("device %d: %v", i, err)
		}
	}
	r := e.do("POST", "/v1/sessions", "", map[string]any{"username": "alice", "authKey": b64(a.AuthKey), "deviceName": "x", "platform": "macos"})
	if r.Status != 403 || !strings.Contains(string(r.Body), "50 devices") {
		t.Fatalf("device cap: %d %s", r.Status, r.Body)
	}
}

func TestLowDiskRefusesWrites(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	free := uint64(100 << 20)
	e.app.DiskSpace = func(string) (uint64, uint64, error) { return free, 100 << 30, nil }
	e.app.ResetDiskCache()
	r := e.do("POST", "/v1/records", a.Token, map[string]any{"records": []any{rec("s", "history", "a", 20)}})
	if r.Status != 507 || errCode(t, r) != "insufficient-storage" {
		t.Fatalf("low disk: %d %s", r.Status, r.Body)
	}
	mustStatus(t, e.do("PUT", "/v1/bundle", a.Token, map[string]any{"nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(32)), "revision": 2}), 507)
	mustStatus(t, e.do("POST", "/v1/accounts", "", newAccountBody("bob", e.invite(), randBytes(32))), 507)
	mustStatus(t, e.do("GET", "/v1/records", a.Token, nil), 200) // reads still work
	// A small disk uses 5% instead of 1 GiB.
	e.app.DiskSpace = func(string) (uint64, uint64, error) { return 600 << 20, 10 << 30, nil }
	e.app.ResetDiskCache()
	mustStatus(t, e.do("POST", "/v1/records", a.Token, map[string]any{"records": []any{rec("s", "history", "a", 20)}}), 200)
}

// withClients makes 127.0.0.1 a trusted proxy, so tests can choose client addresses with X-Forwarded-For.
// Requests without one are refused then, so set e.xff for them.
func withClients(c *config.Config) { c.TrustedProxies = []string{"127.0.0.1"} }

// M1: failures lock a username only from the address they came from.
func TestLockoutPerUsernameAndAddress(t *testing.T) {
	e := newEnv(t, withClients)
	e.xff = "192.0.2.200"
	e.app.Limits.SignInIP = newLooseLimiter()
	a := e.register("alice")
	wrong := map[string]any{"username": "alice", "authKey": b64(randBytes(32)), "deviceName": "x", "platform": "macos"}
	right := map[string]any{"username": "alice", "authKey": b64(a.AuthKey), "deviceName": "x", "platform": "macos"}
	for i := 0; i < 10; i++ {
		e.do("POST", "/v1/sessions", "", wrong, "X-Forwarded-For", "198.51.100.1")
	}
	mustStatus(t, e.do("POST", "/v1/sessions", "", right, "X-Forwarded-For", "198.51.100.1"), 429)
	mustStatus(t, e.do("POST", "/v1/sessions", "", right, "X-Forwarded-For", "198.51.100.2"), 200)

	// Many addresses failing only slow the username down; its owner still gets in.
	e.app.Limits.SignInUserSlow = ratelimit.NewLockout(5, time.Hour, time.Hour, time.Hour)
	for i := 0; i < 6; i++ {
		e.do("POST", "/v1/sessions", "", wrong, "X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i))
	}
	start := time.Now()
	mustStatus(t, e.do("POST", "/v1/sessions", "", right, "X-Forwarded-For", "192.0.2.77"), 200)
	if time.Since(start) < time.Second {
		t.Fatal("no slow-down under a wide attack")
	}
}

// M1 and L2: with a session, failures count against the account, and changes are rate limited.
func TestAccountChangesLimited(t *testing.T) {
	e := newEnv(t, withClients)
	e.xff = "192.0.2.200"
	a := e.register("alice")
	body := map[string]any{"authKey": b64(randBytes(32)), "newAuthKey": b64(randBytes(32)),
		"kdf":    map[string]any{"salt": b64(randBytes(16)), "memory": 65536, "iterations": 3},
		"bundle": map[string]any{"nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(64))}}
	for i := 0; i < 5; i++ {
		mustStatus(t, e.do("POST", "/v1/account/passphrase", a.Token, body, "X-Forwarded-For", "198.51.100.9"), 401)
	}
	mustStatus(t, e.do("POST", "/v1/account/passphrase", a.Token, body, "X-Forwarded-For", "198.51.100.9"), 429)
	mustStatus(t, e.do("DELETE", "/v1/account", a.Token, map[string]any{"authKey": b64(a.AuthKey)}, "X-Forwarded-For", "198.51.100.9"), 429)
	// Those failures didn't lock the username for sign-in from that address.
	mustStatus(t, e.do("POST", "/v1/sessions", "", map[string]any{"username": "alice", "authKey": b64(a.AuthKey), "deviceName": "x", "platform": "macos"},
		"X-Forwarded-For", "198.51.100.9"), 200)
}

// L8: new accounts use default parameters; a taken username uses up the invite.
func TestInviteProbingAndDefaultKDF(t *testing.T) {
	e := newEnv(t)
	e.app.Limits.AccountsIP = newLooseLimiter()
	e.app.Limits.InviteUse = newLooseLimiter()
	e.register("alice")
	body := newAccountBody("carol", e.invite(), randBytes(32))
	body["kdf"] = map[string]any{"salt": b64(randBytes(16)), "memory": 131072, "iterations": 3}
	mustStatus(t, e.do("POST", "/v1/accounts", "", body), 400)

	inv := e.invite()
	for i := 0; i < store.MaxInviteFailures; i++ {
		mustStatus(t, e.do("POST", "/v1/accounts", "", newAccountBody("alice", inv, randBytes(32))), 409)
	}
	mustStatus(t, e.do("POST", "/v1/accounts", "", newAccountBody("dave", inv, randBytes(32))), 403)

	// Each invite is rate limited on its own.
	e.app.Limits.InviteUse = ratelimit.NewLimiter(time.Hour, 2)
	inv = e.invite()
	e.do("POST", "/v1/accounts", "", newAccountBody("alice", inv, randBytes(32)))
	e.do("POST", "/v1/accounts", "", newAccountBody("alice", inv, randBytes(32)))
	mustStatus(t, e.do("POST", "/v1/accounts", "", newAccountBody("erin", inv, randBytes(32))), 429)
}

// L9: guessing tokens locks the address out.
func TestBadTokensLockOut(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	for i := 0; i < 20; i++ {
		mustStatus(t, e.do("GET", "/v1/devices", cryptoutil.NewToken(), nil), 401)
	}
	mustStatus(t, e.do("GET", "/v1/devices", cryptoutil.NewToken(), nil), 429)
	mustStatus(t, e.do("GET", "/v1/devices", a.Token, nil), 200) // a valid token still works (dos_test.go)
}

func TestLimitListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := LimitListener(ln, 2, 10, 10, nil)
	defer l.Close()
	accepted := make(chan net.Conn, 5)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	collect := func() []net.Conn {
		var out []net.Conn
		for {
			select {
			case c := <-accepted:
				out = append(out, c)
			case <-time.After(300 * time.Millisecond):
				return out
			}
		}
	}
	first := collect()
	if len(first) != 2 {
		t.Fatalf("accepted %d of 3 with a cap of 2", len(first))
	}
	first[0].Close() // the server closing a connection frees its slot
	if n := len(collect()); n != 1 {
		t.Fatalf("third connection not accepted after a slot freed (%d)", n)
	}
}
