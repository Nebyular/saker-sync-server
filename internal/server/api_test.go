package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/api"
	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/store"
)

func TestInfoAndSecurityHeaders(t *testing.T) {
	e := newEnv(t)
	r := e.do("GET", "/v1/info", "", nil, "Origin", "https://evil.example")
	mustStatus(t, r, 200)
	m := r.JSON(t)
	if m["server"] != "saker-sync" || m["registration"] != "invite" || fmt.Sprint(m["protocol"]) != "[1]" {
		t.Fatalf("info: %s", r.Body)
	}
	lim := m["limits"].(map[string]any)
	if num(lim["recordBytes"]) != 262144 || num(lim["batchRecords"]) != 500 || num(lim["batchBytes"]) != 4194304 || num(lim["accountBytes"]) != 1<<30 {
		t.Fatalf("limits: %v", lim)
	}
	for _, path := range []string{"/v1/info", "/v1/nope", "/admin/setup", "/", "/admin/static/app.css"} {
		r := e.do("GET", path, "", nil, "Origin", "https://evil.example")
		h := r.Header
		for k, want := range map[string]string{
			"Strict-Transport-Security": "max-age=31536000", "X-Content-Type-Options": "nosniff",
			"Referrer-Policy": "same-origin", "X-Frame-Options": "DENY",
		} {
			if h.Get(k) != want {
				t.Errorf("%s: %s = %q", path, k, h.Get(k))
			}
		}
		csp := h.Get("Content-Security-Policy")
		if !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe") {
			t.Errorf("%s: CSP %q", path, csp)
		}
		if strings.HasPrefix(path, "/admin") && !strings.Contains(csp, "default-src 'self'") {
			t.Errorf("%s: admin CSP %q", path, csp)
		}
		if h.Get("Access-Control-Allow-Origin") != "" || h.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s: CORS headers present", path)
		}
		if strings.HasPrefix(path, "/v1") && h.Get("Set-Cookie") != "" {
			t.Errorf("%s: API set a cookie", path)
		}
	}
	// No CORS preflight.
	r = e.do("OPTIONS", "/v1/records", "", nil, "Origin", "https://evil.example", "Access-Control-Request-Method", "POST")
	if r.Header.Get("Access-Control-Allow-Origin") != "" || r.Status == 200 || r.Status == 204 {
		t.Fatalf("preflight answered: %d %v", r.Status, r.Header)
	}
	if errCode(t, e.do("GET", "/v1/nope", "", nil)) != "not-found" {
		t.Fatal("unknown endpoint")
	}
}

func TestAccountsAndSessions(t *testing.T) {
	e := newEnv(t)
	e.app.Limits.AccountsIP = newLooseLimiter()
	key := randBytes(32)

	// Invites.
	r := e.do("POST", "/v1/accounts", "", newAccountBody("alice", "", key))
	if r.Status != 403 || errCode(t, r) != "forbidden" {
		t.Fatalf("no invite: %d %s", r.Status, r.Body)
	}
	r = e.do("POST", "/v1/accounts", "", newAccountBody("alice", "AAAA-BBBB-CCCC-DDDD", key))
	mustStatus(t, r, 403)
	inv := e.invite()
	r = e.do("POST", "/v1/accounts", "", newAccountBody("alice", strings.ToLower(strings.ReplaceAll(inv, "-", " ")), key))
	mustStatus(t, r, 201)
	m := r.JSON(t)
	tok := m["token"].(string)
	if len(tok) != 43 || m["device"] == "" || m["expires"] == "" {
		t.Fatalf("session: %s", r.Body)
	}
	exp, err := time.Parse(time.RFC3339, m["expires"].(string))
	if err != nil || time.Until(exp) < 364*24*time.Hour {
		t.Fatalf("expires %v", m["expires"])
	}
	// A used invite fails.
	mustStatus(t, e.do("POST", "/v1/accounts", "", newAccountBody("bob", inv, key)), 403)
	// A taken username (case-insensitively) conflicts, and doesn't use up the invite.
	inv2 := e.invite()
	r = e.do("POST", "/v1/accounts", "", newAccountBody("ALICE", inv2, key))
	if r.Status != 409 || errCode(t, r) != "conflict" {
		t.Fatalf("taken: %d %s", r.Status, r.Body)
	}
	mustStatus(t, e.do("POST", "/v1/accounts", "", newAccountBody("bob", inv2, key)), 201)

	// Validation.
	bad := newAccountBody("carol", e.invite(), key)
	bad["kdf"] = map[string]any{"salt": b64(randBytes(16)), "memory": 1024, "iterations": 3}
	if r := e.do("POST", "/v1/accounts", "", bad); r.Status != 400 || errCode(t, r) != "invalid" {
		t.Fatalf("bad kdf: %d %s", r.Status, r.Body)
	}
	bad = newAccountBody("bad name!", e.invite(), key)
	mustStatus(t, e.do("POST", "/v1/accounts", "", bad), 400)
	mustStatus(t, e.do("POST", "/v1/accounts", "", "not json"), 400)
	mustStatus(t, e.do("POST", "/v1/accounts", "", `{"username":"x"} {"again":1}`), 400)

	// Registration closed.
	e.app.Config.Update(func(c *config.Config) { c.Registration = config.RegClosed })
	mustStatus(t, e.do("POST", "/v1/accounts", "", newAccountBody("dave", e.invite(), key)), 403)
	e.app.Config.Update(func(c *config.Config) { c.Registration = config.RegInvite })

	// Prelogin: real parameters for alice, stable fake ones for unknown names.
	real := e.do("POST", "/v1/prelogin", "", map[string]any{"username": "Alice"}).JSON(t)["kdf"].(map[string]any)
	if num(real["memory"]) != 65536 || num(real["iterations"]) != 3 {
		t.Fatalf("prelogin: %v", real)
	}
	f1 := e.do("POST", "/v1/prelogin", "", map[string]any{"username": "nobody"}).JSON(t)["kdf"].(map[string]any)
	f2 := e.do("POST", "/v1/prelogin", "", map[string]any{"username": "NOBODY"}).JSON(t)["kdf"].(map[string]any)
	f3 := e.do("POST", "/v1/prelogin", "", map[string]any{"username": "somebody"}).JSON(t)["kdf"].(map[string]any)
	if fmt.Sprint(f1) != fmt.Sprint(f2) || f1["salt"] == f3["salt"] || len(f1) != len(real) || num(f1["memory"]) != 65536 {
		t.Fatalf("fake prelogin: %v %v %v", f1, f2, f3)
	}

	// Sign-in.
	alice := account{"alice", key, tok, m["device"].(string)}
	other := e.signIn(alice, "Work PC")
	r = e.do("POST", "/v1/sessions", "", map[string]any{"username": "alice", "authKey": b64(randBytes(32)), "deviceName": "x", "platform": "macos"})
	if r.Status != 401 || errCode(t, r) != "unauthorised" {
		t.Fatalf("wrong key: %d %s", r.Status, r.Body)
	}
	r = e.do("POST", "/v1/sessions", "", map[string]any{"username": "nobody", "authKey": b64(key), "deviceName": "x", "platform": "macos"})
	mustStatus(t, r, 401)

	// Devices.
	r = e.do("GET", "/v1/devices", alice.Token, nil)
	mustStatus(t, r, 200)
	if !strings.Contains(string(r.Body), `"current":true`) || strings.Count(string(r.Body), `"id"`) != 2 {
		t.Fatalf("devices: %s", r.Body)
	}
	mustStatus(t, e.do("DELETE", "/v1/devices/"+other.Device, alice.Token, nil), 204)
	mustStatus(t, e.do("GET", "/v1/devices", other.Token, nil), 401)
	mustStatus(t, e.do("DELETE", "/v1/devices/"+other.Device, alice.Token, nil), 404)
	mustStatus(t, e.do("DELETE", "/v1/devices/not-a-device", alice.Token, nil), 404)

	// Authentication failures.
	mustStatus(t, e.do("GET", "/v1/devices", "", nil), 401)
	mustStatus(t, e.do("GET", "/v1/devices", "short", nil), 401)
	mustStatus(t, e.do("GET", "/v1/devices", strings.Repeat("A", 43), nil), 401)
	// The API takes no cookies.
	mustStatus(t, e.do("GET", "/v1/devices", "", nil, "Cookie", "token="+alice.Token+"; __Host-saker-admin="+alice.Token), 401)

	// Admin lock.
	acc, _ := e.app.Store.AccountByUsername(context.Background(), "alice")
	e.app.Store.SetLocked(context.Background(), acc.ID, true)
	if r := e.do("GET", "/v1/devices", alice.Token, nil); r.Status != 403 || errCode(t, r) != "forbidden" {
		t.Fatalf("locked: %d", r.Status)
	}
	r = e.do("POST", "/v1/sessions", "", map[string]any{"username": "alice", "authKey": b64(key), "deviceName": "x", "platform": "macos"})
	mustStatus(t, r, 403)
	e.app.Store.SetLocked(context.Background(), acc.ID, false)

	// Sign out.
	mustStatus(t, e.do("DELETE", "/v1/sessions/current", alice.Token, nil), 204)
	mustStatus(t, e.do("GET", "/v1/devices", alice.Token, nil), 401)
}

func TestSignInLockout(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	// Raise the per-IP sign-in rate so the account lockout is what triggers.
	e.app.Limits.SignInIP = newLooseLimiter()
	wrong := map[string]any{"username": "alice", "authKey": b64(randBytes(32)), "deviceName": "x", "platform": "macos"}
	for i := 0; i < 9; i++ {
		mustStatus(t, e.do("POST", "/v1/sessions", "", wrong), 401)
	}
	r := e.do("POST", "/v1/sessions", "", wrong)
	mustStatus(t, r, 401) // the tenth failure locks
	right := map[string]any{"username": "alice", "authKey": b64(a.AuthKey), "deviceName": "x", "platform": "macos"}
	r = e.do("POST", "/v1/sessions", "", right)
	if r.Status != 429 || errCode(t, r) != "rate-limited" || r.Header.Get("Retry-After") == "" {
		t.Fatalf("locked account: %d %v %s", r.Status, r.Header, r.Body)
	}
	if ra, _ := strconv.Atoi(r.Header.Get("Retry-After")); ra < 800 || ra > 900 {
		t.Fatalf("Retry-After %d, want about 900 (15 minutes)", ra)
	}
	// The existing session still works.
	mustStatus(t, e.do("GET", "/v1/devices", a.Token, nil), 200)
	// An unknown username locks the same way, so lockouts reveal nothing.
	ghost := map[string]any{"username": "ghost", "authKey": b64(randBytes(32)), "deviceName": "x", "platform": "macos"}
	for i := 0; i < 10; i++ {
		e.do("POST", "/v1/sessions", "", ghost)
	}
	mustStatus(t, e.do("POST", "/v1/sessions", "", ghost), 429)
}

func TestSignInRateLimitPerIP(t *testing.T) {
	e := newEnv(t)
	body := map[string]any{"username": "x", "authKey": b64(randBytes(32)), "deviceName": "x", "platform": "macos"}
	got429 := false
	for i := 0; i < 15; i++ {
		body["username"] = fmt.Sprintf("user%d", i)
		if r := e.do("POST", "/v1/sessions", "", body); r.Status == 429 {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("no per-IP sign-in limit")
	}
	got429 = false
	for i := 0; i < 40; i++ {
		if r := e.do("POST", "/v1/prelogin", "", map[string]any{"username": fmt.Sprintf("u%d", i)}); r.Status == 429 {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("no prelogin limit")
	}
	// Account creation: per IP, and wrong invite codes lock out.
	got429 = false
	for i := 0; i < 8; i++ {
		r := e.do("POST", "/v1/accounts", "", newAccountBody(fmt.Sprintf("n%d", i), "WRNG-CODE-WRNG-CODE", randBytes(32)))
		if r.Status == 429 {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("no invite lockout")
	}
}

func TestBundle(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	r := e.do("GET", "/v1/bundle", a.Token, nil)
	mustStatus(t, r, 200)
	if num(r.JSON(t)["revision"]) != 1 {
		t.Fatalf("bundle: %s", r.Body)
	}
	nb := map[string]any{"nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(80)), "revision": 3}
	r = e.do("PUT", "/v1/bundle", a.Token, nb)
	if r.Status != 409 || errCode(t, r) != "conflict" || num(r.JSON(t)["revision"]) != 1 || r.JSON(t)["ciphertext"] == "" {
		t.Fatalf("conflict: %d %s", r.Status, r.Body)
	}
	nb["revision"] = 2
	mustStatus(t, e.do("PUT", "/v1/bundle", a.Token, nb), 200)
	mustStatus(t, e.do("PUT", "/v1/bundle", a.Token, nb), 409) // same revision again
	r = e.do("GET", "/v1/bundle", a.Token, nil)
	if m := r.JSON(t); num(m["revision"]) != 2 || m["ciphertext"] != nb["ciphertext"] {
		t.Fatalf("after put: %s", r.Body)
	}
	nb["revision"] = 3
	nb["nonce"] = b64(randBytes(11))
	mustStatus(t, e.do("PUT", "/v1/bundle", a.Token, nb), 400)
	r = e.do("GET", "/v1/records", a.Token, nil)
	if num(r.JSON(t)["bundleRevision"]) != 2 {
		t.Fatalf("bundleRevision: %s", r.Body)
	}
}

func TestRecords(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	space, other := "8b0e5d1c-0000-4000-8000-000000000001", "space-two"
	post := func(recs ...map[string]any) resp {
		return e.do("POST", "/v1/records", a.Token, map[string]any{"records": recs})
	}
	r := post(rec(space, "favourites", "fav-1", 100), rec(space, "favourites", "fav-2", 100), rec(other, "settings", "s1", 50))
	mustStatus(t, r, 200)
	if num(r.JSON(t)["cursor"]) != 3 {
		t.Fatalf("cursor: %s", r.Body)
	}
	// Overwrite fav-1: it moves to cursor 4 and appears once.
	mustStatus(t, post(rec(space, "favourites", "fav-1", 120)), 200)
	r = e.do("GET", "/v1/records?since=0", a.Token, nil)
	m := r.JSON(t)
	recs := m["records"].([]any)
	if len(recs) != 3 || num(m["cursor"]) != 4 || m["more"] != false || num(m["oldest"]) != 0 || num(m["bundleRevision"]) != 1 {
		t.Fatalf("get: %s", r.Body)
	}
	last := int64(0)
	for _, x := range recs {
		c := num(x.(map[string]any)["cursor"])
		if c <= last {
			t.Fatal("records not in cursor order")
		}
		last = c
		if x.(map[string]any)["device"] != a.Device {
			t.Fatal("device not set from token")
		}
	}
	if recs[2].(map[string]any)["id"] != "fav-1" {
		t.Fatal("overwritten record not last")
	}
	// since, limit and space.
	r = e.do("GET", "/v1/records?since=2&limit=1", a.Token, nil)
	m = r.JSON(t)
	if len(m["records"].([]any)) != 1 || m["more"] != true || num(m["cursor"]) != 3 {
		t.Fatalf("page: %s", r.Body)
	}
	r = e.do("GET", "/v1/records?since=3", a.Token, nil)
	m = r.JSON(t)
	if len(m["records"].([]any)) != 1 || m["more"] != false || num(m["cursor"]) != 4 {
		t.Fatalf("since=3: %s", r.Body)
	}
	r = e.do("GET", "/v1/records?space="+other, a.Token, nil)
	m = r.JSON(t)
	if len(m["records"].([]any)) != 1 || num(m["cursor"]) != 4 {
		t.Fatalf("space filter: %s", r.Body)
	}
	for _, q := range []string{"since=-1", "since=x", "limit=0", "limit=1001", "space=UPPER"} {
		mustStatus(t, e.do("GET", "/v1/records?"+q, a.Token, nil), 400)
	}
	// A deletion carries its encrypted tombstone, which comes back as it was sent.
	tombstone := tomb(space, "favourites", "fav-2")
	mustStatus(t, post(tombstone), 200)
	r = e.do("GET", "/v1/records?since=4", a.Token, nil)
	d := r.JSON(t)["records"].([]any)[0].(map[string]any)
	if d["deleted"] != true || d["nonce"] != tombstone["nonce"] || d["ciphertext"] != tombstone["ciphertext"] || d["id"] != "fav-2" {
		t.Fatalf("tombstone: %s", r.Body)
	}

	// Validation.
	for name, x := range map[string]map[string]any{
		"collection":        {"space": space, "collection": "Bad", "id": "a", "nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(20))},
		"collection length": {"space": space, "collection": "a" + strings.Repeat("b", 32), "id": "a", "nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(20))},
		"id":                {"space": space, "collection": "history", "id": "A_B", "nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(20))},
		"id length":         {"space": space, "collection": "history", "id": strings.Repeat("a", 65), "nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(20))},
		"space":             {"space": "", "collection": "history", "id": "a", "nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(20))},
		"nonce size":        {"space": space, "collection": "history", "id": "a", "nonce": b64(randBytes(8)), "ciphertext": b64(randBytes(20))},
		"base64":            {"space": space, "collection": "history", "id": "a", "nonce": "!!!", "ciphertext": b64(randBytes(20))},
		"short ciphertext":  {"space": space, "collection": "history", "id": "a", "nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(8))},
		"bare deletion":     {"space": space, "collection": "history", "id": "a", "deleted": true},
		"deletion no nonce": {"space": space, "collection": "history", "id": "a", "deleted": true, "ciphertext": b64(randBytes(20))},
		"negative ifCursor": {"space": space, "collection": "history", "id": "a", "nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(20)), "ifCursor": -1},
	} {
		if r := post(x); r.Status != 400 || errCode(t, r) != "invalid" {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	mustStatus(t, e.do("POST", "/v1/records", a.Token, map[string]any{"records": []any{}}), 400)
	// A batch must name the bundle revision that encrypted it (a raw body, so the helper doesn't add it).
	noRev, _ := json.Marshal(map[string]any{"records": []any{rec(space, "history", "a", 20)}})
	if r := e.do("POST", "/v1/records", a.Token, noRev); r.Status != 400 || errCode(t, r) != "invalid" {
		t.Errorf("no bundleRevision: %d %s", r.Status, r.Body)
	}
	// Sizes.
	if r := post(rec(space, "history", "big", 256<<10+1)); r.Status != 413 || errCode(t, r) != "too-large" {
		t.Fatalf("record too large: %d %s", r.Status, r.Body)
	}
	mustStatus(t, post(rec(space, "history", "max", 256<<10)), 200)
	many := make([]map[string]any, 501)
	for i := range many {
		many[i] = rec(space, "history", fmt.Sprintf("h%d", i), 16)
	}
	mustStatus(t, post(many...), 413)
	huge := make([]map[string]any, 20)
	for i := range huge {
		huge[i] = rec(space, "history", fmt.Sprintf("x%d", i), 250<<10)
	}
	if r := post(huge...); r.Status != 413 {
		t.Fatalf("batch bytes: %d", r.Status)
	}
	// The batch is atomic: nothing of a failed batch is stored.
	mixed := []map[string]any{rec(space, "history", "ok-1", 20), {"space": space, "collection": "history", "id": "BAD"}}
	mustStatus(t, post(mixed...), 400)
	r = e.do("GET", "/v1/records?since=0&limit=1000", a.Token, nil)
	if strings.Contains(string(r.Body), "ok-1") {
		t.Fatal("part of a failed batch was stored")
	}
}

// Key rotation (spec 3.5): a batch encrypted with an older bundle's keys is refused, and a re-encrypted record is
// stored only if nobody wrote that record since it was read.
func TestRecordsBundleRevisionAndIfCursor(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	post := func(body map[string]any) resp { return e.do("POST", "/v1/records", a.Token, body) }
	mustStatus(t, post(map[string]any{"records": []any{rec("s", "favourites", "x", 40)}, "bundleRevision": 1}), 200) // cursor 1
	mustStatus(t, e.do("PUT", "/v1/bundle", a.Token, map[string]any{"nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(64)), "revision": 2}), 200)
	r := post(map[string]any{"records": []any{rec("s", "favourites", "y", 40)}, "bundleRevision": 1})
	if r.Status != 409 || errCode(t, r) != "conflict" || num(r.JSON(t)["bundleRevision"]) != 2 {
		t.Fatalf("stale bundle: %d %s", r.Status, r.Body)
	}
	if strings.Contains(string(e.do("GET", "/v1/records?since=0", a.Token, nil).Body), `"id":"y"`) {
		t.Fatal("a batch with a stale bundle was stored")
	}
	mustStatus(t, post(map[string]any{"records": []any{rec("s", "favourites", "y", 40)}, "bundleRevision": 2}), 200) // cursor 2
	mustStatus(t, post(map[string]any{"records": []any{rec("s", "favourites", "y", 40)}, "bundleRevision": -1}), 400)

	// x is at cursor 1: a rewrite based on it is stored; one based on an older read is skipped, as is one of a
	// record the server doesn't have. The rest of the batch is stored.
	newer := rec("s", "favourites", "x", 40)
	newer["ifCursor"] = 1
	stale := rec("s", "favourites", "x", 40)
	stale["ifCursor"] = 1
	missing := rec("s", "favourites", "gone", 40)
	missing["ifCursor"] = 2
	mustStatus(t, post(map[string]any{"records": []any{newer}}), 200) // cursor 3
	r = post(map[string]any{"records": []any{stale, missing, rec("s", "favourites", "z", 40)}})
	mustStatus(t, r, 200)
	if num(r.JSON(t)["cursor"]) != 4 {
		t.Fatalf("cursor after skipping: %s", r.Body)
	}
	m := e.do("GET", "/v1/records?since=0", a.Token, nil).JSON(t)
	byID := map[string]map[string]any{}
	for _, x := range m["records"].([]any) {
		byID[x.(map[string]any)["id"].(string)] = x.(map[string]any)
	}
	if byID["x"]["ciphertext"] != newer["ciphertext"] || num(byID["x"]["cursor"]) != 3 || byID["gone"] != nil || byID["z"] == nil {
		t.Fatalf("ifCursor: %v", m)
	}
}

func TestAccountStorageLimit(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Limits.AccountBytes = 300 << 10 })
	a := e.register("alice")
	post := func(id string, n int) resp {
		return e.do("POST", "/v1/records", a.Token, map[string]any{"records": []any{rec("s", "history", id, n)}})
	}
	mustStatus(t, post("a", 200<<10), 200)
	r := post("b", 200<<10)
	if r.Status != 413 || errCode(t, r) != "too-large" {
		t.Fatalf("over account limit: %d %s", r.Status, r.Body)
	}
	// Replacing a record counts only the difference.
	mustStatus(t, post("a", 250<<10), 200)
	// Deleting frees space.
	mustStatus(t, e.do("POST", "/v1/records", a.Token, map[string]any{"records": []any{tomb("s", "history", "a")}}), 200)
	mustStatus(t, post("b", 200<<10), 200)
}

func TestDeleteSpace(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	mustStatus(t, e.do("POST", "/v1/records", a.Token, map[string]any{"records": []any{rec("s1", "history", "a", 30), rec("s2", "history", "b", 30)}}), 200)
	mustStatus(t, e.do("DELETE", "/v1/spaces/s1", a.Token, nil), 204)
	mustStatus(t, e.do("DELETE", "/v1/spaces/BAD", a.Token, nil), 400)
	r := e.do("GET", "/v1/records", a.Token, nil)
	if strings.Contains(string(r.Body), `"s1"`) || !strings.Contains(string(r.Body), `"s2"`) {
		t.Fatalf("space not deleted: %s", r.Body)
	}
	r = e.do("POST", "/v1/records", a.Token, map[string]any{"records": []any{rec("s1", "history", "c", 30)}})
	if r.Status != 409 {
		t.Fatalf("write to deleted space: %d", r.Status)
	}
}

func TestPassphraseChangeAndAccountDeletion(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	b := e.signIn(a, "Second")
	newKey := randBytes(32)
	body := map[string]any{"authKey": b64(randBytes(32)), "newAuthKey": b64(newKey),
		"kdf":    map[string]any{"salt": b64(randBytes(16)), "memory": 131072, "iterations": 4},
		"bundle": map[string]any{"nonce": b64(randBytes(12)), "ciphertext": b64(randBytes(64))}}
	mustStatus(t, e.do("POST", "/v1/account/passphrase", a.Token, body), 400) // only the default parameters
	newSalt := randBytes(16)
	body["kdf"] = map[string]any{"salt": b64(newSalt), "memory": 65536, "iterations": 3}
	mustStatus(t, e.do("POST", "/v1/account/passphrase", a.Token, body), 401)
	body["authKey"] = b64(a.AuthKey)
	r := e.do("POST", "/v1/account/passphrase", a.Token, body)
	mustStatus(t, r, 200)
	if num(r.JSON(t)["revision"]) != 2 {
		t.Fatalf("revision: %s", r.Body)
	}
	mustStatus(t, e.do("GET", "/v1/devices", b.Token, nil), 401) // other sessions end
	mustStatus(t, e.do("GET", "/v1/devices", a.Token, nil), 200) // this one stays
	kdf := e.do("POST", "/v1/prelogin", "", map[string]any{"username": "alice"}).JSON(t)["kdf"].(map[string]any)
	if kdf["salt"] != b64(newSalt) {
		t.Fatalf("new kdf: %v", kdf)
	}
	r = e.do("POST", "/v1/sessions", "", map[string]any{"username": "alice", "authKey": b64(a.AuthKey), "deviceName": "x", "platform": "macos"})
	mustStatus(t, r, 401)
	a.AuthKey = newKey
	c := e.signIn(a, "Third")

	mustStatus(t, e.do("DELETE", "/v1/account", c.Token, map[string]any{"authKey": b64(randBytes(32))}), 401)
	mustStatus(t, e.do("DELETE", "/v1/account", c.Token, map[string]any{"authKey": b64(newKey)}), 204)
	mustStatus(t, e.do("GET", "/v1/devices", a.Token, nil), 401)
	if _, err := e.app.Store.AccountByUsername(context.Background(), "alice"); err != store.ErrNotFound {
		t.Fatal("account still there")
	}
}

func TestPurgeAndOldest(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	ctx := context.Background()
	recs := []any{rec("s", "history", "a", 20), rec("s", "history", "b", 20), rec("s", "history", "c", 20)}
	mustStatus(t, e.do("POST", "/v1/records", a.Token, map[string]any{"records": recs}), 200)
	del := map[string]any{"records": []any{tomb("s", "history", "a")}}
	mustStatus(t, e.do("POST", "/v1/records", a.Token, del), 200) // cursor 4
	mustStatus(t, e.do("POST", "/v1/records", a.Token, map[string]any{"records": []any{rec("s", "history", "d", 20)}}), 200)

	// Nothing is old enough yet.
	if res, _ := e.app.Store.Purge(ctx); res.Tombstones != 0 {
		t.Fatal("purged a young tombstone")
	}
	// 181 days later the tombstone goes and oldest rises to its cursor.
	e.app.Store.SetClock(func() time.Time { return time.Now().Add(181 * 24 * time.Hour) })
	res, err := e.app.Store.Purge(ctx)
	if err != nil || res.Tombstones != 1 || res.Invites != 1 {
		t.Fatalf("purge: %+v %v", res, err)
	}
	e.app.Store.SetClock(time.Now)
	r := e.do("GET", "/v1/records?since=0", a.Token, nil)
	m := r.JSON(t)
	if num(m["oldest"]) != 4 || strings.Contains(string(r.Body), `"id":"a"`) || len(m["records"].([]any)) != 3 {
		t.Fatalf("after purge: %s", r.Body)
	}
	// The session, unused for a year by then, is purged too.
	e.app.Store.SetClock(func() time.Time { return time.Now().Add(400 * 24 * time.Hour) })
	res, _ = e.app.Store.Purge(ctx)
	e.app.Store.SetClock(time.Now)
	if res.Sessions != 1 || res.Devices != 1 {
		t.Fatalf("session/invite purge: %+v", res)
	}
	mustStatus(t, e.do("GET", "/v1/records", a.Token, nil), 401)
}

func TestEvents(t *testing.T) {
	old := api.KeepAlive
	api.KeepAlive = 200 * time.Millisecond
	defer func() { api.KeepAlive = old }()
	e := newEnv(t)
	a := e.register("alice")
	b := e.signIn(a, "Other")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.srv.URL+"/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+a.Token)
	res, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("events: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	lines := make(chan string, 100)
	go func() {
		sc := bufio.NewScanner(res.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	waitFor := func(want string) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					t.Fatalf("stream ended waiting for %q", want)
				}
				if strings.HasPrefix(l, want) {
					return
				}
			case <-deadline:
				t.Fatalf("no %q", want)
			}
		}
	}
	waitFor(": connected")
	// A write by this device doesn't notify itself; one by the other device does.
	mustStatus(t, e.do("POST", "/v1/records", a.Token, map[string]any{"records": []any{rec("s", "tabs", "t", 20)}}), 200)
	mustStatus(t, e.do("POST", "/v1/records", b.Token, map[string]any{"records": []any{rec("s", "tabs", "u", 20)}}), 200)
	waitFor("event: changed")
	waitFor(`data: {"cursor": 2}`)
	waitFor(": keep-alive")

	// At most 8 streams per account.
	var extra []*http.Response
	for i := 0; i < 7; i++ {
		rq, _ := http.NewRequestWithContext(ctx, "GET", e.srv.URL+"/v1/events", nil)
		rq.Header.Set("Authorization", "Bearer "+b.Token)
		rs, err := e.srv.Client().Do(rq)
		if err != nil || rs.StatusCode != 200 {
			t.Fatalf("stream %d: %v %v", i, err, rs.StatusCode)
		}
		extra = append(extra, rs)
	}
	time.Sleep(100 * time.Millisecond)
	if r := e.do("GET", "/v1/events", b.Token, nil); r.Status != 429 {
		t.Fatalf("ninth stream: %d", r.Status)
	}
	for _, rs := range extra {
		rs.Body.Close()
	}

	// Removing the device ends its stream at the next keep-alive check.
	mustStatus(t, e.do("DELETE", "/v1/devices/"+a.Device, b.Token, nil), 204)
	deadline := time.After(5 * time.Second)
	for {
		select {
		case _, ok := <-lines:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("stream of a removed device stayed open")
		}
	}
}

func TestBodyAndHeaderLimits(t *testing.T) {
	e := newEnv(t)
	a := e.register("alice")
	// Bodies over the cap are refused before being read.
	big := `{"username":"` + strings.Repeat("a", 20<<10) + `"}`
	if r := e.do("POST", "/v1/prelogin", "", big); r.Status != 413 || errCode(t, r) != "too-large" {
		t.Fatalf("prelogin body: %d", r.Status)
	}
	huge := strings.Repeat("x", 5<<20)
	if r := e.do("POST", "/v1/records", a.Token, huge); r.Status != 413 {
		t.Fatalf("records body: %d", r.Status)
	}
}

// TestEventsOutliveServerTimeouts checks that an event stream isn't cut by the
// server's read and write timeouts (it sets its own deadline per write).
func TestEventsOutliveServerTimeouts(t *testing.T) {
	old := api.KeepAlive
	api.KeepAlive = 300 * time.Millisecond
	defer func() { api.KeepAlive = old }()
	e := newEnv(t)
	a := e.register("alice")
	h, _ := Handler(e.app, e.hub)
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ReadTimeout = time.Second
	srv.Config.WriteTimeout = time.Second
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	for _, proto := range []string{"h2", "http/1.1"} {
		tr := srv.Client().Transport.(*http.Transport).Clone()
		if proto == "http/1.1" {
			tr.ForceAttemptHTTP2 = false
			tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
			tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		}
		req, _ := http.NewRequest("GET", srv.URL+"/v1/events", nil)
		req.Header.Set("Authorization", "Bearer "+a.Token)
		res, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(res.Body)
		start, n := time.Now(), 0
		for time.Since(start) < 3*time.Second && sc.Scan() {
			if strings.HasPrefix(sc.Text(), ": keep-alive") {
				n++
			}
		}
		res.Body.Close()
		if time.Since(start) < 3*time.Second || n < 6 {
			t.Fatalf("%s: stream ended after %v with %d keep-alives", proto, time.Since(start), n)
		}
	}
}
