// Package admin serves the setup and admin web app at /admin (spec 10.1, 10.2).
// Pages are rendered on the server with html/template; the only script and
// stylesheet are embedded first-party files, so the CSP forbids inline code.
package admin

import (
	"context"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/app"
	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
	"github.com/Nebyular/saker-sync-server/internal/store"
	"github.com/Nebyular/saker-sync-server/internal/totp"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Cookie names. The __Host- prefix makes browsers insist on Secure, Path=/ and no Domain.
const (
	sessionCookie = "__Host-saker-admin"
	preCookie     = "__Host-saker-pre"
	knownCookie   = "__Host-saker-known" // a browser that has signed in before
)

// Session lifetimes (spec 10.5).
const (
	sessionLifetime = 12 * time.Hour
	reauthWindow    = 15 * time.Minute
	formLimit       = 64 << 10
	minPassword     = 14
	maxPassword     = 256
	recoveryCount   = 10
)

// Admin is the web app.
type Admin struct {
	app   *app.App
	mux   *http.ServeMux
	pages map[string]*template.Template

	mu      sync.Mutex
	setups  map[string]*setupState // keyed by the hashed pre-session cookie
	pending map[string]pendingTOTP // new authenticator secrets, keyed by hashed session id
	update  updateState

	// RestartPending is set when a saved change needs the listeners restarted.
	restartPending bool
}

type setupState struct {
	created time.Time
	codeOK  bool
	secret  []byte
}

type pendingTOTP struct {
	secret  []byte
	created time.Time
}

// New builds the admin app.
func New(a *app.App) (*Admin, error) {
	ad := &Admin{app: a, mux: http.NewServeMux(), setups: map[string]*setupState{}, pending: map[string]pendingTOTP{}}
	if err := ad.loadTemplates(); err != nil {
		return nil, err
	}
	ad.routes()
	return ad, nil
}

func (ad *Admin) loadTemplates() error {
	funcs := template.FuncMap{
		"bytes": humanBytes,
		"date": func(t time.Time) string {
			if t.IsZero() {
				return "never"
			}
			return t.UTC().Format("2 Jan 2006 15:04 UTC")
		},
		"iso":  func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"ago":  ago,
		"join": strings.Join,
	}
	ad.pages = map[string]*template.Template{}
	names, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return err
	}
	for _, n := range names {
		base := path.Base(n)
		if base == "layout.html" || base == "partials.html" {
			continue
		}
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/partials.html", n)
		if err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		ad.pages[strings.TrimSuffix(base, ".html")] = t
	}
	return nil
}

func (ad *Admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !ad.app.AdminAllowed(r) {
		ad.app.LogAnon(slog.LevelWarn, "admin request refused: address not allowed", "ip", ad.app.ClientIP(r))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintln(w, "The Saker Sync admin pages aren't available from this network.")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if !sameOrigin(r) {
			ad.app.LogAnon(slog.LevelWarn, "admin request refused: cross-origin", "ip", ad.app.ClientIP(r))
			http.Error(w, "This form must be sent from the Saker Sync admin pages.", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, formLimit)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "The form couldn't be read.", http.StatusBadRequest)
			return
		}
	}
	ad.mux.ServeHTTP(w, r)
}

// sameOrigin checks the Origin header (spec 10.5) and, when a browser sends it,
// Sec-Fetch-Site. A POST without Origin is refused.
func sameOrigin(r *http.Request) bool {
	if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" {
		return false
	}
	o := r.Header.Get("Origin")
	if o == "" || o == "null" {
		return false
	}
	u, err := url.Parse(o)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && strings.EqualFold(u.Host, r.Host) && u.Path == ""
}

// ---- rendering

type pageData struct {
	Title    string
	Nav      string
	CSRF     string
	Admin    string
	Done     string
	Error    string
	Restart  bool
	P        any
	SignedIn bool
}

// Messages shown after a redirect; the query names one, so no user text is reflected.
var doneMessages = map[string]string{
	"locked": "The account is locked.", "unlocked": "The account is unlocked.", "deleted": "The account and its data are deleted.",
	"revoked": "The invite is revoked.", "device-removed": "The device is removed and signed out.",
	"password": "The admin password is changed.", "totp": "The new authenticator is set up.",
	"signed-out": "Every other admin session is signed out.", "networks": "The allowed networks are saved.",
	"settings": "The settings are saved.", "auto-backup": "Automatic backups are saved.",
	"restart": "Saker Sync restarted with the new settings.", "access": "Connection settings saved.",
	"backup-now": "A backup was written to the backup folder.",
}

func (ad *Admin) render(w http.ResponseWriter, r *http.Request, page string, d pageData) {
	t := ad.pages[page]
	if t == nil {
		http.Error(w, "missing page", http.StatusInternalServerError)
		return
	}
	if d.Done == "" {
		d.Done = doneMessages[r.URL.Query().Get("done")]
	}
	ad.mu.Lock()
	d.Restart = ad.restartPending
	ad.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	status := http.StatusOK
	if d.Error != "" && r.Method == http.MethodPost {
		status = http.StatusUnprocessableEntity
	}
	w.WriteHeader(status)
	if err := t.Execute(w, d); err != nil {
		ad.app.Log.Error("template", "page", page, "err", err)
	}
}

func redirect(w http.ResponseWriter, r *http.Request, to string) {
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// ---- pre-session (sign-in and setup forms)

func (ad *Admin) preToken(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(preCookie); err == nil && len(c.Value) == 43 {
		return c.Value
	}
	return ad.newPreToken(w)
}

func (ad *Admin) newPreToken(w http.ResponseWriter) string {
	tok := cryptoutil.NewToken()
	http.SetCookie(w, &http.Cookie{Name: preCookie, Value: tok, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 3600})
	return tok
}

func (ad *Admin) preCSRF(tok string) string {
	return hex.EncodeToString(cryptoutil.MAC(ad.app.Key("admin pre-session csrf"), tok))
}

func (ad *Admin) checkPreCSRF(r *http.Request) (string, bool) {
	c, err := r.Cookie(preCookie)
	if err != nil || len(c.Value) != 43 {
		return "", false
	}
	want := ad.preCSRF(c.Value)
	return c.Value, cryptoutil.Equal([]byte(want), []byte(r.PostFormValue("csrf")))
}

// ---- sessions

type sessionKey struct{}

type adminSession struct {
	*store.AdminSession
	id string
}

func sess(r *http.Request) *adminSession {
	s, _ := r.Context().Value(sessionKey{}).(*adminSession)
	return s
}

func (ad *Admin) loadSession(r *http.Request) *adminSession {
	c, err := r.Cookie(sessionCookie)
	if err != nil || len(c.Value) != 43 {
		return nil
	}
	s, err := ad.app.Store.AdminSessionByID(r.Context(), cryptoutil.SHA256(c.Value))
	if err != nil {
		return nil
	}
	return &adminSession{s, c.Value}
}

// startSession signs the browser in. verified is the password hash its sign-in was checked against.
func (ad *Admin) startSession(w http.ResponseWriter, r *http.Request, verified string) error {
	id := cryptoutil.NewToken()
	now := ad.app.Now()
	agent := r.UserAgent()
	if len(agent) > 200 {
		agent = agent[:200]
	}
	if err := ad.app.Store.CreateAdminSession(r.Context(), store.AdminSession{
		IDHash: cryptoutil.SHA256(id), CSRF: cryptoutil.RandomBytes(32), Created: now, LastAuth: now,
		Expires: now.Add(sessionLifetime), IP: ad.app.ClientIP(r), Agent: agent,
	}, verified); err != nil {
		return err
	}
	setSessionCookie(w, id, sessionLifetime)
	if ad.knownBrowser(r) == "" {
		tok := cryptoutil.NewToken()
		http.SetCookie(w, &http.Cookie{Name: knownCookie, Value: tok + "." + ad.knownMAC(tok), Path: "/", Secure: true, HttpOnly: true,
			SameSite: http.SameSiteStrictMode, MaxAge: 365 * 24 * 3600})
	}
	return nil
}

func setSessionCookie(w http.ResponseWriter, id string, life time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(life.Seconds())})
}

// renewSession gives the browser's session a new id and CSRF token, so a copy
// of the old cookie stops working, and records when the password was last entered.
func (ad *Admin) renewSession(w http.ResponseWriter, r *http.Request, lastAuth time.Time, verified string) error {
	s, id := sess(r), cryptoutil.NewToken()
	if err := ad.app.Store.RenewAdminSession(r.Context(), s.IDHash, cryptoutil.SHA256(id), cryptoutil.RandomBytes(32), lastAuth, verified); err != nil {
		return err
	}
	setSessionCookie(w, id, s.Expires.Sub(ad.app.Now()))
	return nil
}

func (ad *Admin) knownMAC(tok string) string {
	return hex.EncodeToString(cryptoutil.MAC(ad.app.Key("admin known browser"), tok))
}

// knownBrowser returns a key for a browser that has signed in before, or "".
func (ad *Admin) knownBrowser(r *http.Request) string {
	c, err := r.Cookie(knownCookie)
	if err != nil {
		return ""
	}
	tok, mac, _ := strings.Cut(c.Value, ".")
	if len(tok) != 43 || !cryptoutil.Equal([]byte(mac), []byte(ad.knownMAC(tok))) {
		return ""
	}
	return "browser:" + tok
}

// limitKey is what admin sign-in attempts are counted against: the address or,
// for a browser that has signed in before, the browser, so that others who
// share its address (or its IPv6 /64) can't lock it out.
func (ad *Admin) limitKey(r *http.Request) string {
	if k := ad.knownBrowser(r); k != "" {
		return k
	}
	return ad.app.IPKey(r)
}

func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

func (s *adminSession) csrf() string { return hex.EncodeToString(s.CSRF) }

// signedIn wraps pages that need an admin session. POSTs must carry the
// session's CSRF token, and unless fresh is false they need a password and
// code entered within the last 15 minutes.
func (ad *Admin) signedIn(fresh bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		done, err := ad.app.Store.SetupDone(r.Context())
		if err != nil {
			ad.fail(w, r, err)
			return
		}
		if !done {
			redirect(w, r, "/admin/setup")
			return
		}
		s := ad.loadSession(r)
		if s == nil {
			if r.Method == http.MethodGet {
				redirect(w, r, "/admin/login")
			} else {
				http.Error(w, "Your admin session has ended. Sign in again.", http.StatusUnauthorized)
			}
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !cryptoutil.Equal([]byte(s.csrf()), []byte(r.PostFormValue("csrf"))) {
				http.Error(w, "The form has expired. Go back, reload the page and try again.", http.StatusForbidden)
				return
			}
			if fresh && ad.app.Now().Sub(s.LastAuth) > reauthWindow {
				next := "/admin"
				if ref := r.PostFormValue("back"); safeNext(ref) {
					next = ref
				}
				redirect(w, r, "/admin/reauth?next="+url.QueryEscape(next))
				return
			}
		}
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, s)))
	}
}

// safeNext accepts only local admin paths, so the redirect can't leave the app.
func safeNext(p string) bool {
	return (p == "/admin" || strings.HasPrefix(p, "/admin/")) && !strings.Contains(p, "//") &&
		!strings.ContainsAny(p, "\\\r\n") && len(p) < 200
}

func (ad *Admin) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	if errors.Is(err, cryptoutil.ErrBusy) {
		http.Error(w, "The server is busy. Try again shortly.", http.StatusServiceUnavailable)
		return
	}
	if errors.Is(err, store.ErrStaleAuth) {
		http.Error(w, "The admin password has just been changed. Sign in again.", http.StatusConflict)
		return
	}
	ad.app.Log.Error("admin error", "route", r.Pattern, "err", err)
	http.Error(w, "Something went wrong. The server log has details.", http.StatusInternalServerError)
}

func (ad *Admin) base(r *http.Request, title, nav string) pageData {
	d := pageData{Title: title, Nav: nav}
	if s := sess(r); s != nil {
		d.CSRF = s.csrf()
		d.SignedIn = true
		if a, err := ad.app.Store.GetAdmin(r.Context()); err == nil {
			d.Admin = a.Username
		}
	}
	return d
}

// ---- second factor

func (ad *Admin) totpKey() []byte { return ad.app.Key("admin totp") }

var totpAAD = []byte("saker-sync admin totp")

func (ad *Admin) sealTOTP(secret []byte) []byte {
	return cryptoutil.Seal(ad.totpKey(), secret, totpAAD)
}

func (ad *Admin) openTOTP(enc []byte) ([]byte, error) {
	return cryptoutil.Open(ad.totpKey(), enc, totpAAD)
}

// SlowDown is the delay added to admin sign-ins for a username that has failed
// often from many addresses.
var SlowDown = 2 * time.Second

// codeLockKey is the one key of Limits.AdminCodeFail.
const codeLockKey = "admin"

// checkCredentials verifies the admin's password and a TOTP or recovery code,
// with lockouts and the sign-in log. It returns the admin or, on failure, a
// message for people.
// Failures lock out the address (or known browser) they came from; failures for
// the username from many addresses only slow it down, so knowing the username
// isn't enough to lock the admin out. Wrong authenticator codes with the right
// password lock authenticator codes, not recovery codes, whatever the address.
func (ad *Admin) checkCredentials(r *http.Request, pool *cryptoutil.Pool, kind, username, password, code string) (*store.Admin, string, error) {
	key := ad.limitKey(r)
	userKey := "admin:" + hex.EncodeToString(cryptoutil.SHA256(strings.ToLower(username))) // of any length
	lim := ad.app.Limits
	if ok, wait := lim.AdminIP.Allow(key); !ok {
		return nil, tooMany(wait), nil
	}
	// The attempt is reserved before it's checked, so concurrent attempts can't
	// all pass the lockout.
	done, ok, wait := lim.AdminFailIP.Begin(key)
	if !ok {
		return nil, tooMany(wait), nil
	}
	defer func() { done(false) }() // only the first call counts
	if busy, _ := lim.AdminFailUser.Locked(userKey); busy {
		select {
		case <-time.After(SlowDown):
		case <-r.Context().Done():
			return nil, "", r.Context().Err()
		}
	}
	a, err := ad.app.Store.GetAdmin(r.Context())
	if err != nil {
		return nil, "", err
	}
	nameOK := cryptoutil.Equal([]byte(strings.ToLower(a.Username)), []byte(strings.ToLower(username)))
	if len(password) > maxPassword {
		password = password[:maxPassword]
	}
	pwOK, err := cryptoutil.VerifyPassword(r.Context(), pool, a.PwHash, []byte(password))
	if err != nil {
		return nil, "", err
	}
	// From here on the client can't stop the request: how it ended would tell
	// whether the password was right, and the attempt would go uncounted.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	ip, result := ad.app.ClientIP(r), "ok"
	logName := a.Username
	switch {
	case !nameOK:
		logName = "(unknown username)" // it may be a password typed in the wrong box
		result = "wrong username, password or code"
	case !pwOK:
		result = "wrong username, password or code"
	default:
		ok, err := ad.secondFactor(ctx, a, code)
		if err != nil {
			ad.app.Log.Error("admin second factor", "err", err)
		}
		if err != nil || !ok {
			result = "right password, wrong code"
		}
	}
	done(result != "ok")
	if result == "ok" || !ad.app.LowDisk() {
		if err := ad.app.Store.LogSignIn(ctx, kind, ip, logName, result); err != nil {
			ad.app.LogAnon(slog.LevelError, "couldn't write the sign-in log", "err", err)
		}
	}
	if result != "ok" {
		lim.AdminFailUser.Fail(userKey)
		ad.app.LogAnon(slog.LevelWarn, "admin sign-in failed", "ip", ip)
		return nil, "The username, password or code is wrong. If you're sure of the password, try a recovery code.", nil
	}
	lim.AdminFailIP.Succeed(key)
	lim.AdminFailUser.Succeed(userKey)
	ad.app.Log.Info("admin signed in", "kind", kind, "ip", ip)
	return a, "", nil
}

func (ad *Admin) secondFactor(ctx context.Context, a *store.Admin, code string) (bool, error) {
	code = strings.TrimSpace(code)
	digits := strings.ReplaceAll(code, " ", "")
	if len(digits) == totp.Digits {
		secret, err := ad.openTOTP(a.TOTPEnc)
		if err != nil {
			return false, fmt.Errorf("the authenticator secret can't be decrypted (was secret.key replaced?): %w", err)
		}
		// Reserved like other attempts, so parallel guesses can't pass the lock.
		done, ok, _ := ad.app.Limits.AdminCodeFail.Begin(codeLockKey)
		if !ok {
			return false, nil
		}
		step, ok := totp.Verify(secret, digits, ad.app.Now(), a.TOTPLast)
		done(!ok)
		if !ok {
			return false, nil
		}
		return ad.app.Store.SetTOTPLast(ctx, step) // false if raced by a replay
	}
	n := cryptoutil.NormaliseCode(code)
	if len(n) != 16 {
		return false, nil
	}
	return ad.app.Store.UseRecoveryCode(ctx, cryptoutil.SHA256(n))
}

func tooMany(wait time.Duration) string {
	m := int(wait.Minutes()) + 1
	return fmt.Sprintf("Too many attempts. Try again in %d minute%s.", m, plural(m))
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// newRecoveryCodes makes ten codes and their hashes.
func newRecoveryCodes() ([]string, [][]byte) {
	codes := make([]string, recoveryCount)
	hashes := make([][]byte, recoveryCount)
	for i := range codes {
		codes[i] = cryptoutil.NewCode(4)
		hashes[i] = cryptoutil.SHA256(cryptoutil.NormaliseCode(codes[i]))
	}
	return codes, hashes
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d bytes", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		m := int(d.Minutes())
		return fmt.Sprintf("%d minute%s ago", m, plural(m))
	case d < 48*time.Hour:
		h := int(d.Hours())
		return fmt.Sprintf("%d hour%s ago", h, plural(h))
	default:
		dd := int(d.Hours() / 24)
		return fmt.Sprintf("%d days ago", dd)
	}
}
