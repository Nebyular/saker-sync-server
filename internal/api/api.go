// Package api implements the Saker Sync HTTP API (spec section 7). It reads no
// cookies and sends no CORS headers; it authenticates with bearer tokens only.
package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/app"
	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
	"github.com/Nebyular/saker-sync-server/internal/proof"
	"github.com/Nebyular/saker-sync-server/internal/ratelimit"
	"github.com/Nebyular/saker-sync-server/internal/store"
)

// Token lifetime (spec 7.3).
const tokenLifetime = 365 * 24 * time.Hour

// Body caps for requests other than record batches.
const (
	smallBody  = 16 << 10
	bundleBody = 1 << 20
)

// Event-stream settings; variables so tests can shorten them.
var (
	KeepAlive      = 30 * time.Second
	StreamLifetime = time.Hour
)

// API serves /v1/ and /v2/.
type API struct {
	app  *app.App
	hub  *Hub
	mux  *http.ServeMux
	gate *gate

	challenges *proof.Challenges
	dummyKey   []byte // a public key nobody has the private one of, checked for unknown usernames
}

// New returns the API handler.
func New(a *app.App, hub *Hub) *API {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	dummy, err := k.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	h := &API{app: a, hub: hub, mux: http.NewServeMux(), gate: newGate(),
		challenges: proof.NewChallenges(a.Key("challenge v2"), a.Now), dummyKey: dummy}
	m := h.mux
	bundle := func() int64 { return bundleBody }
	batch := func() int64 { return a.Config.Get().Limits.BatchBytes }
	m.HandleFunc("GET /v1/info", h.info)
	m.HandleFunc("POST /v1/accounts", h.limitBody(true, bundle, h.createAccount))
	m.HandleFunc("POST /v1/prelogin", h.prelogin)
	m.HandleFunc("POST /v1/sessions", h.createSession)
	m.HandleFunc("POST /v1/account/passphrase", h.auth(1, h.limitBody(false, bundle, h.changePassphrase)))
	m.HandleFunc("DELETE /v1/account", h.auth(1, h.deleteAccount))
	m.HandleFunc("POST /v2/accounts", h.limitBody(true, bundle, h.createAccountV2))
	m.HandleFunc("POST /v2/prelogin", h.preloginV2)
	m.HandleFunc("POST /v2/sessions", h.createSessionV2)
	m.HandleFunc("POST /v2/account/passphrase", h.auth(2, h.limitBody(false, bundle, h.changePassphraseV2)))
	m.HandleFunc("POST /v2/account/upgrade", h.auth(1, h.limitBody(false, bundle, h.upgradeAccount)))
	m.HandleFunc("DELETE /v2/account", h.auth(2, h.deleteAccountV2))
	for v, p := range map[int]string{1: "/v1", 2: "/v2"} {
		m.HandleFunc("DELETE "+p+"/sessions/current", h.auth(v, h.deleteSession))
		m.HandleFunc("DELETE "+p+"/spaces/{space}", h.auth(v, h.limitSlot(h.deleteSpace)))
		m.HandleFunc("GET "+p+"/devices", h.auth(v, h.listDevices))
		m.HandleFunc("DELETE "+p+"/devices/{id}", h.auth(v, h.deleteDevice))
		m.HandleFunc("GET "+p+"/bundle", h.auth(v, h.limitRead(h.getBundle)))
		m.HandleFunc("PUT "+p+"/bundle", h.auth(v, h.limitBody(false, bundle, h.putBundle)))
		m.HandleFunc("GET "+p+"/records", h.auth(v, h.limitRead(h.getRecords)))
		m.HandleFunc("POST "+p+"/records", h.auth(v, h.limitBody(false, batch, h.postRecords)))
		m.HandleFunc("GET "+p+"/events", h.auth(v, h.events))
		m.HandleFunc(p+"/", func(w http.ResponseWriter, r *http.Request) {
			writeError(w, http.StatusNotFound, "not-found", "There is no such API endpoint.")
		})
	}
	return h
}

// ServeHTTP refuses requests sent by web pages: Saker's own requests carry no
// Origin or Sec-Fetch-Site header, and a page on another site could otherwise
// use up its visitors' sign-in attempts. Opening /v1/info in a browser works.
func (h *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	site := r.Header.Get("Sec-Fetch-Site")
	if r.Method != http.MethodGet && r.Method != http.MethodHead && (len(r.Header.Values("Origin")) > 0 || (site != "" && site != "none")) {
		writeError(w, http.StatusForbidden, "forbidden", "Web pages can't use this API.")
		return
	}
	h.mux.ServeHTTP(w, r)
}

// ---- responses

type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, errorBody{code, msg})
}

func writeLimited(w http.ResponseWriter, wait time.Duration) {
	secs := int(math.Ceil(wait.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeError(w, http.StatusTooManyRequests, "rate-limited", "Too many requests. Try again later.")
}

func (h *API) internalError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, cryptoutil.ErrBusy) {
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "unavailable", "The server is busy. Try again shortly.")
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	switch {
	case errors.Is(err, store.ErrSignedOut):
		writeError(w, http.StatusUnauthorized, "unauthorised", "This device is signed out. Sign in again.")
		return
	case errors.Is(err, store.ErrLocked):
		writeError(w, http.StatusForbidden, "forbidden", "This account is locked. Ask the server's administrator.")
		return
	case errors.Is(err, store.ErrStaleAuth):
		writeError(w, http.StatusUnauthorized, "unauthorised", "The username or passphrase is wrong.")
		return
	}
	h.app.Log.Error("internal error", "route", r.Pattern, "err", err)
	writeError(w, http.StatusServiceUnavailable, "unavailable", "The server couldn't complete the request.")
}

// readBody reads the request body up to limit bytes. On failure it has already
// answered and returns false.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	if r.ContentLength > limit {
		writeError(w, http.StatusRequestEntityTooLarge, "too-large", fmt.Sprintf("The request body is larger than %d bytes.", limit))
		return nil, false
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "too-large", fmt.Sprintf("The request body is larger than %d bytes.", limit))
		} else if errors.Is(err, errAccountBusy) {
			writeLimited(w, time.Second)
		} else if errors.Is(err, errBusy) {
			writeBusy(w)
		} else {
			writeError(w, http.StatusBadRequest, "invalid", "The request body couldn't be read.")
		}
		return nil, false
	}
	return b, true
}

func badRequest(w http.ResponseWriter, err error) {
	var tooMany errTooMany
	var tooLarge errRecordTooLarge
	switch {
	case errors.As(err, &tooMany), errors.As(err, &tooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "too-large", err.Error())
	default:
		var inv errInvalid
		msg := "The request is invalid."
		if errors.As(err, &inv) {
			msg = inv.msg
		}
		writeError(w, http.StatusBadRequest, "invalid", msg)
	}
}

func timeJSON(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// ---- authentication

type session struct {
	*store.Session
	tokenHash []byte
	token     string
}

type sessionKey struct{}

func current(r *http.Request) *session { return r.Context().Value(sessionKey{}).(*session) }

func bearer(r *http.Request) (string, bool) {
	v := r.Header.Get("Authorization")
	scheme, tok, ok := strings.Cut(v, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok = strings.TrimSpace(tok)
	if len(tok) != 43 { // 32 bytes, base64url without padding
		return "", false
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(tok); err != nil {
		return "", false
	}
	return tok, true
}

// auth wraps a handler that needs a valid session of an account of a protocol
// version. Only requests without a
// valid token count against, and are refused by, the bad-token lockouts: a
// valid token always works, so others behind the same address (NAT, one /64)
// can't lock its owner out. Tokens are 32 random bytes, so looking one up
// before the lockout gives guessers nothing.
func (h *API) auth(version int, next func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := bearer(r)
		var hash []byte
		var se *store.Session
		err := store.ErrNotFound
		if ok {
			hash = cryptoutil.SHA256(tok)
			se, err = h.app.Store.SessionByToken(r.Context(), hash)
		}
		if errors.Is(err, store.ErrNotFound) {
			if !h.badToken(w, r) {
				return
			}
			if !ok {
				w.Header().Set("WWW-Authenticate", `Bearer realm="saker-sync"`)
				writeError(w, http.StatusUnauthorized, "unauthorised", "Sign in first.")
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="saker-sync", error="invalid_token"`)
			writeError(w, http.StatusUnauthorized, "unauthorised", "This device is signed out. Sign in again.")
			return
		}
		if err != nil {
			h.internalError(w, r, err)
			return
		}
		app.Info(r.Context()).AccountID = se.AccountID
		if se.Locked {
			writeError(w, http.StatusForbidden, "forbidden", "This account is locked. Ask the server's administrator.")
			return
		}
		if se.Version != version {
			writeWrongVersion(w, se.Version)
			return
		}
		if ok, wait := h.app.Limits.APIAccount.Allow(strconv.FormatInt(se.AccountID, 10)); !ok {
			writeLimited(w, wait)
			return
		}
		// Using a token renews it (spec 7.3). Writes are spaced out to a minute.
		now := h.app.Now()
		if now.Sub(se.LastUsed) > time.Minute {
			// If the database is busy or full, the request goes on and the next one tries again.
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			if err := h.app.Store.TouchSession(ctx, hash, se.DeviceID, now.Add(tokenLifetime)); err != nil && r.Context().Err() == nil {
				h.app.Log.Warn("couldn't renew a session", "err", err)
			}
			cancel()
		}
		ctx := context.WithValue(r.Context(), sessionKey{}, &session{Session: se, tokenHash: hash, token: tok})
		next(w, r.WithContext(ctx))
	}
}

// badToken counts a request without a valid token against its address and,
// for IPv6, its /48. It answers 429 and returns false if either is locked.
func (h *API) badToken(w http.ResponseWriter, r *http.Request) bool {
	lim := h.app.Limits
	ipKey, netKey := h.app.IPKey(r), h.app.NetKey(r)
	if netKey != "" {
		if locked, wait := lim.BadTokenNet.Locked(netKey); locked {
			writeLimited(w, wait)
			return false
		}
	}
	if locked, wait := lim.BadTokenIP.Locked(ipKey); locked {
		writeLimited(w, wait)
		return false
	}
	lim.BadTokenIP.Fail(ipKey)
	if netKey != "" {
		lim.BadTokenNet.Fail(netKey)
	}
	return true
}

// Lockout keys. A sign-in's failures count against the username from that
// client address only, so one address can't lock someone else out; failures
// across all addresses only slow the username down. Requests with a valid
// session count against the account.
func signInLockKey(username, ipKey string) string {
	return "u:" + strings.ToLower(username) + "|" + ipKey
}
func usernameKey(username string) string { return "u:" + strings.ToLower(username) }
func accountLockKey(id int64) string     { return "a:" + strconv.FormatInt(id, 10) }

// slowDown is the delay added to a sign-in for a username under a wide attack.
var slowDown = 2 * time.Second

// verifyAuthKey checks an authKey against an account, with lockouts and the
// sign-in log. It answers the request itself when it returns false. With a
// session (passphrase change, account deletion) the account's own lockout is
// used instead of the username's.
func (h *API) verifyAuthKey(w http.ResponseWriter, r *http.Request, acc *store.Account, username string, authKey []byte, what string, se *session) bool {
	hash := cryptoutil.DummyHash(cryptoutil.AuthKeyParams)
	if acc != nil {
		hash = acc.AuthHash
	}
	return h.verify(w, r, acc, username, what, se, func(ctx context.Context, pool *cryptoutil.Pool) (bool, error) {
		return cryptoutil.VerifyPassword(ctx, pool, hash, authKey)
	})
}

// verify runs a check of an account's credentials for verifyAuthKey and
// verifyProof, which share the lockouts and the sign-in log. acc is nil for an
// unknown username; the check then always counts as failed.
func (h *API) verify(w http.ResponseWriter, r *http.Request, acc *store.Account, username, what string, se *session, check func(context.Context, *cryptoutil.Pool) (bool, error)) bool {
	lim := h.app.Limits
	ipKey := h.app.IPKey(r)
	var lock *ratelimit.Lockout
	var key string
	// Attempts are reserved before Argon2 and counted as failures only if they
	// fail, so concurrent attempts can't all pass a lockout before any fails.
	finishIP, finishNet := func(bool) {}, func(bool) {}
	pool := cryptoutil.APIPool
	if se != nil {
		// Per device: a stolen token can't use up its owner's attempts.
		lock, key = lim.AccountAuthFail, accountLockKey(se.AccountID)+"|"+se.DeviceID
		pool = cryptoutil.SessionPool
	} else {
		if netKey := h.app.NetKey(r); netKey != "" {
			done, ok, wait := lim.SignInNetFail.Begin(netKey)
			if !ok {
				writeLimited(w, wait)
				return false
			}
			finishNet = done
			defer func() { finishNet(false) }() // only the first call counts
		}
		lock, key = lim.SignInAccount, signInLockKey(username, ipKey)
		if locked, wait := lim.SignInIPFail.Locked(ipKey); locked {
			writeLimited(w, wait)
			return false
		}
		// Many failures from many addresses: slow down, never lock the owner out.
		if busy, _ := lim.SignInUserSlow.Locked(usernameKey(username)); busy {
			select {
			case <-time.After(slowDown):
			case <-r.Context().Done():
				return false
			}
		}
		done, ok, wait := lim.SignInIPFail.Begin(ipKey)
		if !ok {
			writeLimited(w, wait)
			return false
		}
		finishIP = done
	}
	finish, ok, wait := lock.Begin(key)
	if !ok {
		finishIP(false)
		writeLimited(w, wait)
		return false
	}
	ok, err := check(r.Context(), pool)
	if err != nil {
		finish(false)
		finishIP(false)
		h.internalError(w, r, err)
		return false
	}
	ok = ok && acc != nil
	finish(!ok)
	finishIP(!ok)
	finishNet(!ok)
	ip := h.app.ClientIP(r)
	// The attempt is logged even if the client has gone.
	logCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	log := func(result string) {
		if result != "ok" && h.app.LowDisk() {
			return // anyone can cause failures; the space left is for the server's own work
		}
		name := username
		if acc == nil {
			name = "(unknown username)" // it may be a passphrase typed in the wrong box
		}
		if err := h.app.Store.LogSignIn(logCtx, "api "+what, ip, name, result); err != nil {
			h.app.LogAnon(slog.LevelError, "couldn't write the sign-in log", "err", err)
		}
	}
	if !ok {
		if se == nil {
			lim.SignInUserSlow.Fail(usernameKey(username))
		}
		log("wrong username or passphrase")
		writeError(w, http.StatusUnauthorized, "unauthorised", "The username or passphrase is wrong.")
		return false
	}
	lock.Succeed(key)
	if acc.Locked {
		log("account locked")
		writeError(w, http.StatusForbidden, "forbidden", "This account is locked. Ask the server's administrator.")
		return false
	}
	log("ok")
	return true
}
