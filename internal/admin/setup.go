package admin

import (
	"encoding/hex"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
	"github.com/Nebyular/saker-sync-server/internal/qrsvg"
	"github.com/Nebyular/saker-sync-server/internal/store"
	"github.com/Nebyular/saker-sync-server/internal/totp"
)

var adminNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}$`)

const setupStateLifetime = time.Hour

func (ad *Admin) routes() {
	m := ad.mux
	static, _ := fsSub(staticFS, "static")
	m.Handle("GET /admin/static/", http.StripPrefix("/admin/static/", http.FileServerFS(static)))

	m.HandleFunc("GET /admin/setup", ad.setupPage)
	m.HandleFunc("POST /admin/setup/code", ad.setupCode)
	m.HandleFunc("POST /admin/setup/admin", ad.setupAdmin)
	m.HandleFunc("GET /admin/setup/access", ad.signedIn(false, ad.accessPage))
	m.HandleFunc("POST /admin/setup/access", ad.signedIn(true, ad.accessSave))
	m.HandleFunc("GET /admin/setup/invite", ad.signedIn(false, ad.setupInvitePage))
	m.HandleFunc("POST /admin/setup/invite", ad.signedIn(true, ad.inviteCreate))

	m.HandleFunc("GET /admin/login", ad.loginPage)
	m.HandleFunc("POST /admin/login", ad.login)
	m.HandleFunc("POST /admin/logout", ad.signedIn(false, ad.logout))
	m.HandleFunc("GET /admin/reauth", ad.signedIn(false, ad.reauthPage))
	m.HandleFunc("POST /admin/reauth", ad.signedIn(false, ad.reauth))

	m.HandleFunc("GET /admin", ad.signedIn(false, ad.overview))
	m.HandleFunc("GET /admin/{$}", ad.signedIn(false, ad.overview))
	m.HandleFunc("POST /admin/restart", ad.signedIn(true, ad.restart))

	m.HandleFunc("GET /admin/users", ad.signedIn(false, ad.usersPage))
	m.HandleFunc("POST /admin/users/{id}/lock", ad.signedIn(true, ad.userLock(true)))
	m.HandleFunc("POST /admin/users/{id}/unlock", ad.signedIn(true, ad.userLock(false)))
	m.HandleFunc("POST /admin/users/{id}/delete", ad.signedIn(true, ad.userDelete))

	m.HandleFunc("GET /admin/invites", ad.signedIn(false, ad.invitesPage))
	m.HandleFunc("POST /admin/invites", ad.signedIn(true, ad.inviteCreate))
	m.HandleFunc("POST /admin/invites/{id}/revoke", ad.signedIn(true, ad.inviteRevoke))

	m.HandleFunc("GET /admin/devices", ad.signedIn(false, ad.devicesPage))
	m.HandleFunc("POST /admin/devices/{id}/remove", ad.signedIn(true, ad.deviceRemove))

	m.HandleFunc("GET /admin/security", ad.signedIn(false, ad.securityPage))
	m.HandleFunc("POST /admin/security/password", ad.signedIn(true, ad.passwordChange))
	// These ask for the password and a code themselves; the third needs what the first made.
	m.HandleFunc("POST /admin/security/totp/new", ad.signedIn(false, ad.totpStart))
	m.HandleFunc("POST /admin/security/totp", ad.signedIn(false, ad.totpConfirm))
	m.HandleFunc("POST /admin/security/recovery", ad.signedIn(false, ad.recoveryRenew))
	m.HandleFunc("POST /admin/security/signout", ad.signedIn(true, ad.signOutOthers))
	m.HandleFunc("POST /admin/security/networks", ad.signedIn(true, ad.networksSave))

	m.HandleFunc("GET /admin/backups", ad.signedIn(false, ad.backupsPage))
	m.HandleFunc("POST /admin/backups/download", ad.signedIn(true, ad.backupDownload))
	m.HandleFunc("POST /admin/backups/auto", ad.signedIn(true, ad.backupAuto))
	m.HandleFunc("POST /admin/backups/now", ad.signedIn(true, ad.backupNow))

	m.HandleFunc("GET /admin/settings", ad.signedIn(false, ad.settingsPage))
	m.HandleFunc("POST /admin/settings", ad.signedIn(true, ad.settingsSave))

	m.HandleFunc("/admin/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
}

func (ad *Admin) setupState(tok string, create bool) *setupState {
	key := hex.EncodeToString(cryptoutil.SHA256(tok))
	ad.mu.Lock()
	defer ad.mu.Unlock()
	now := ad.app.Now()
	for k, s := range ad.setups {
		if now.Sub(s.created) > setupStateLifetime {
			delete(ad.setups, k)
		}
	}
	s := ad.setups[key]
	if s == nil && create {
		if len(ad.setups) >= 100 {
			return nil
		}
		s = &setupState{created: now}
		ad.setups[key] = s
	}
	return s
}

type setupData struct {
	Step      int
	QR        template.HTML
	Secret    string
	Username  string
	Codes     []string
	MinLength int
}

func (ad *Admin) setupPage(w http.ResponseWriter, r *http.Request) {
	done, err := ad.app.Store.SetupDone(r.Context())
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	if done {
		redirect(w, r, "/admin")
		return
	}
	tok := ad.preToken(w, r)
	d := pageData{Title: "Set up Saker Sync", CSRF: ad.preCSRF(tok)}
	st := ad.setupState(tok, false)
	if st == nil || !st.codeOK {
		d.P = setupData{Step: 1}
		ad.render(w, r, "setup-code", d)
		return
	}
	ad.renderSetupAdmin(w, r, d, st, "", "")
}

func (ad *Admin) renderSetupAdmin(w http.ResponseWriter, r *http.Request, d pageData, st *setupState, username, errMsg string) {
	qr, err := qrsvg.SVG(totp.URI("Saker Sync", "admin", st.secret), "QR code for your authenticator app")
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	d.Error = errMsg
	d.P = setupData{Step: 2, QR: qr, Secret: totp.GroupedSecret(st.secret), Username: username, MinLength: minPassword}
	ad.render(w, r, "setup-admin", d)
}

func (ad *Admin) setupCode(w http.ResponseWriter, r *http.Request) {
	if done, err := ad.app.Store.SetupDone(r.Context()); err != nil || done {
		redirect(w, r, "/admin")
		return
	}
	tok, ok := ad.checkPreCSRF(r)
	if !ok {
		http.Error(w, "The form has expired. Reload the page and try again.", http.StatusForbidden)
		return
	}
	d := pageData{Title: "Set up Saker Sync", CSRF: ad.preCSRF(tok), P: setupData{Step: 1}}
	ipKey := ad.app.IPKey(r)
	if locked, wait := ad.app.Limits.SetupFail.Locked(ipKey); locked {
		d.Error = tooMany(wait)
		ad.render(w, r, "setup-code", d)
		return
	}
	if !ad.app.CheckSetupCode(r.PostFormValue("code")) {
		ad.app.Limits.SetupFail.Fail(ipKey)
		ad.app.LogAnon(slog.LevelWarn, "wrong setup code", "ip", ad.app.ClientIP(r))
		d.Error = "That setup code is wrong. Copy it from the server's log."
		ad.render(w, r, "setup-code", d)
		return
	}
	ad.app.Limits.SetupFail.Succeed(ipKey)
	// The right code counts only for a new cookie: other services on this host
	// name can read or set the one the browser came with.
	st := ad.setupState(ad.newPreToken(w), true)
	if st == nil {
		http.Error(w, "Too many setups in progress. Try again later.", http.StatusServiceUnavailable)
		return
	}
	secret, err := totp.NewSecret()
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	ad.mu.Lock()
	st.codeOK, st.secret = true, secret
	ad.mu.Unlock()
	redirect(w, r, "/admin/setup")
}

// checkNewPassword returns a message if a new admin password isn't acceptable.
func checkNewPassword(username, pw, confirm string) string {
	n := utf8.RuneCountInString(pw)
	switch {
	case n < minPassword:
		return "The password must be at least 14 characters."
	case len(pw) > maxPassword:
		return "The password must be at most 256 bytes."
	case pw != confirm:
		return "The two passwords don't match."
	case strings.EqualFold(pw, username):
		return "The password can't be the username."
	}
	return ""
}

func (ad *Admin) setupAdmin(w http.ResponseWriter, r *http.Request) {
	if done, err := ad.app.Store.SetupDone(r.Context()); err != nil || done {
		redirect(w, r, "/admin")
		return
	}
	tok, ok := ad.checkPreCSRF(r)
	if !ok {
		http.Error(w, "The form has expired. Reload the page and try again.", http.StatusForbidden)
		return
	}
	st := ad.setupState(tok, false)
	if st == nil || !st.codeOK {
		redirect(w, r, "/admin/setup")
		return
	}
	d := pageData{Title: "Set up Saker Sync", CSRF: ad.preCSRF(tok)}
	username := strings.TrimSpace(r.PostFormValue("username"))
	pw := r.PostFormValue("password")
	if !adminNameRE.MatchString(username) {
		ad.renderSetupAdmin(w, r, d, st, username, "The username is 1 to 64 letters, digits and . _ @ + - characters.")
		return
	}
	if msg := checkNewPassword(username, pw, r.PostFormValue("confirm")); msg != "" {
		ad.renderSetupAdmin(w, r, d, st, username, msg)
		return
	}
	step, ok := totp.Verify(st.secret, r.PostFormValue("code"), ad.app.Now(), 0)
	if !ok {
		ad.renderSetupAdmin(w, r, d, st, username, "That authenticator code is wrong. Check the time on your phone and try the newest code.")
		return
	}
	hash, err := cryptoutil.HashPassword(r.Context(), cryptoutil.AdminPool, []byte(pw), cryptoutil.AdminParams)
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	codes, hashes := newRecoveryCodes()
	if err := ad.app.Store.CreateAdmin(r.Context(), username, hash, ad.sealTOTP(st.secret), step, hashes); errors.Is(err, store.ErrExists) {
		redirect(w, r, "/admin/login") // another browser finished setup first
		return
	} else if err != nil {
		ad.fail(w, r, err)
		return
	}
	ad.app.EndSetupCode()
	ad.mu.Lock()
	for k := range ad.setups {
		delete(ad.setups, k)
	}
	ad.mu.Unlock()
	clearCookie(w, preCookie)
	ad.app.Store.LogSignIn(r.Context(), "admin setup", ad.app.ClientIP(r), username, "admin created")
	ad.app.Log.Info("setup: admin created; the setup code is no longer valid")
	if err := ad.startSession(w, r, hash); err != nil {
		ad.fail(w, r, err)
		return
	}
	ad.render(w, r, "setup-recovery", pageData{Title: "Save your recovery codes", P: setupData{Step: 2, Codes: codes}})
}

type AccessData struct {
	Step                       int
	Config                     config.Config
	EnvTLS, EnvDomain, EnvAddr bool
	EnvAddresses               bool
	Host                       string
	Setup                      bool
}

func (ad *Admin) accessData(r *http.Request, setup bool) AccessData {
	cs := ad.app.Config
	return AccessData{Step: 3, Config: cs.Get(), EnvTLS: cs.FromEnv("SAKER_SYNC_TLS"), EnvDomain: cs.FromEnv("SAKER_SYNC_DOMAIN"),
		EnvAddr: cs.FromEnv("SAKER_SYNC_ADDR"), EnvAddresses: cs.FromEnv("SAKER_SYNC_ADDRESSES"), Host: r.Host, Setup: setup}
}

func (ad *Admin) accessPage(w http.ResponseWriter, r *http.Request) {
	d := ad.base(r, "How devices reach this server", "")
	d.P = ad.accessData(r, true)
	ad.render(w, r, "setup-access", d)
}

// saveAccess applies the connection form; it returns a message on error.
func (ad *Admin) saveAccess(r *http.Request) string {
	mode := r.PostFormValue("tls")
	domain := strings.ToLower(strings.TrimSpace(r.PostFormValue("domain")))
	email := strings.TrimSpace(r.PostFormValue("email"))
	proxies := splitLines(r.PostFormValue("proxies"))
	addresses := splitLines(r.PostFormValue("addresses"))
	before := ad.app.Config.Get()
	err := ad.app.Config.Update(func(c *config.Config) {
		switch mode {
		case config.TLSSelfSigned:
			c.TLS = mode
		case config.TLSACME:
			c.TLS, c.Domain, c.ACMEMail = mode, domain, email
		case config.TLSProxy:
			c.TLS, c.TrustedProxies = mode, proxies
			// The form doesn't send them when the environment sets them.
			if !ad.app.Config.FromEnv("SAKER_SYNC_ADDRESSES") {
				c.Addresses = addresses
			}
			if domain != "" {
				c.Domain = domain
			}
		case config.TLSFiles:
			c.TLS = mode
			c.CertFile = strings.TrimSpace(r.PostFormValue("certFile"))
			c.KeyFile = strings.TrimSpace(r.PostFormValue("keyFile"))
		default:
			c.TLS = "?"
		}
	})
	if err != nil {
		return "Those settings can't be used: " + err.Error() + "."
	}
	after := ad.app.Config.Get()
	if after.TLS != before.TLS || after.Domain != before.Domain || after.CertFile != before.CertFile || after.KeyFile != before.KeyFile {
		ad.mu.Lock()
		ad.restartPending = true
		ad.mu.Unlock()
	}
	return ""
}

func (ad *Admin) accessSave(w http.ResponseWriter, r *http.Request) {
	if msg := ad.saveAccess(r); msg != "" {
		d := ad.base(r, "How devices reach this server", "")
		d.Error = msg
		d.P = ad.accessData(r, true)
		ad.render(w, r, "setup-access", d)
		return
	}
	redirect(w, r, "/admin/setup/invite")
}

func (ad *Admin) setupInvitePage(w http.ResponseWriter, r *http.Request) {
	d := ad.base(r, "Invite your first device", "")
	d.P = struct{ Step int }{4}
	ad.render(w, r, "setup-invite", d)
}

func splitLines(s string) []string {
	var out []string
	for _, l := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' || r == ' ' }) {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}
