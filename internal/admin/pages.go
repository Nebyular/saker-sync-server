package admin

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/backup"
	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
	"github.com/Nebyular/saker-sync-server/internal/netutil"
	"github.com/Nebyular/saker-sync-server/internal/qrsvg"
	"github.com/Nebyular/saker-sync-server/internal/store"
	"github.com/Nebyular/saker-sync-server/internal/tlsconf"
	"github.com/Nebyular/saker-sync-server/internal/totp"
)

func fsSub(f fs.FS, dir string) (fs.FS, error) { return fs.Sub(f, dir) }

// ---- sign-in

type loginData struct {
	Username string
	Next     string
}

func (ad *Admin) loginPage(w http.ResponseWriter, r *http.Request) {
	if done, _ := ad.app.Store.SetupDone(r.Context()); !done {
		redirect(w, r, "/admin/setup")
		return
	}
	if ad.loadSession(r) != nil {
		redirect(w, r, "/admin")
		return
	}
	tok := ad.preToken(w, r)
	ad.render(w, r, "login", pageData{Title: "Sign in", CSRF: ad.preCSRF(tok), P: loginData{}})
}

func (ad *Admin) login(w http.ResponseWriter, r *http.Request) {
	if done, _ := ad.app.Store.SetupDone(r.Context()); !done {
		redirect(w, r, "/admin/setup")
		return
	}
	tok, ok := ad.checkPreCSRF(r)
	if !ok {
		http.Error(w, "The form has expired. Reload the page and try again.", http.StatusForbidden)
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	a, msg, err := ad.checkCredentials(r, cryptoutil.AdminPool, "admin sign-in", username, r.PostFormValue("password"), r.PostFormValue("code"))
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	if a == nil {
		ad.render(w, r, "login", pageData{Title: "Sign in", CSRF: ad.preCSRF(tok), Error: msg, P: loginData{Username: username}})
		return
	}
	clearCookie(w, preCookie)
	if err := ad.startSession(w, r, a.PwHash); err != nil {
		ad.fail(w, r, err)
		return
	}
	redirect(w, r, "/admin")
}

func (ad *Admin) logout(w http.ResponseWriter, r *http.Request) {
	ad.app.Store.DeleteAdminSession(r.Context(), sess(r).IDHash)
	clearCookie(w, sessionCookie)
	redirect(w, r, "/admin/login")
}

func (ad *Admin) reauthPage(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if !safeNext(next) {
		next = "/admin"
	}
	d := ad.base(r, "Confirm it's you", "")
	d.P = loginData{Username: d.Admin, Next: next}
	ad.render(w, r, "reauth", d)
}

func (ad *Admin) reauth(w http.ResponseWriter, r *http.Request) {
	next := r.PostFormValue("next")
	if !safeNext(next) {
		next = "/admin"
	}
	d := ad.base(r, "Confirm it's you", "")
	a, msg, err := ad.checkCredentials(r, cryptoutil.AdminSessionPool, "admin re-entry", d.Admin, r.PostFormValue("password"), r.PostFormValue("code"))
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	if a == nil {
		d.Error = msg
		d.P = loginData{Username: d.Admin, Next: next}
		ad.render(w, r, "reauth", d)
		return
	}
	if err := ad.renewSession(w, r, ad.app.Now(), a.PwHash); err != nil {
		ad.fail(w, r, err)
		return
	}
	redirect(w, r, next)
}

// ---- overview

type overviewData struct {
	Version     string
	Update      updateState
	UpdateCheck bool
	Cert        tlsconf.CertInfo
	CertDays    int
	Addresses   []string
	Totals      store.Totals
	DBBytes     int64
	Backup      backup.Status
	Schedule    string
	Warnings    []string
	Streams     int
}

func (ad *Admin) overview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c := ad.app.Config.Get()
	o := overviewData{Version: ad.app.Version, UpdateCheck: c.UpdateCheck}
	if c.UpdateCheck {
		o.Update = ad.checkUpdate()
	}
	if ad.app.TLS != nil {
		o.Cert = ad.app.TLS.Info()
		if !o.Cert.NotAfter.IsZero() {
			o.CertDays = int(time.Until(o.Cert.NotAfter).Hours() / 24)
		}
	}
	o.Addresses = ad.serverAddresses(r)
	var err error
	if o.Totals, err = ad.app.Store.Totals(ctx); err != nil {
		ad.fail(w, r, err)
		return
	}
	for _, suffix := range []string{"", "-wal"} {
		if st, err := os.Stat(ad.app.Store.Path() + suffix); err == nil {
			o.DBBytes += st.Size()
		}
	}
	o.Backup = ad.app.Backups.Status(ctx)
	o.Schedule = ad.app.Backups.Describe()
	o.Warnings = ad.warnings(r, c, o)
	d := ad.base(r, "Overview", "overview")
	d.P = o
	ad.render(w, r, "overview", d)
}

func (ad *Admin) warnings(r *http.Request, c config.Config, o overviewData) []string {
	var ws []string
	nets, _ := config.ParseNetworks(c.AdminNetworks)
	for _, p := range nets {
		if publicPrefix(p) {
			ws = append(ws, fmt.Sprintf("The admin pages can be reached from the internet: the allowed networks include %s. Allow only the networks you manage them from.", p))
			break
		}
	}
	if !ad.app.SpeaksV2() {
		ws = append(ws, "Enter the addresses your devices use (Settings › Connection). Behind a reverse proxy, new versions of Saker can't sign in until you do.")
	} else if old, err := ad.app.Store.HasVersion1(r.Context()); err == nil && old {
		ws = append(ws, "Some accounts need an update (see Users). Their owners can do it in Saker's Sync settings.")
	}
	if ip, _ := ad.app.ClientAddr(r); netutil.IsPublic(ip) {
		ws = append(ws, "You're reaching the admin pages from a public internet address.")
	}
	if o.Cert.Unavailable == "" && !o.Cert.NotAfter.IsZero() && o.CertDays < 14 {
		ws = append(ws, fmt.Sprintf("The certificate expires in %d days.", o.CertDays))
	}
	if o.Totals.Accounts > 0 && (o.Backup.Last.IsZero() || time.Since(o.Backup.Last) > 7*24*time.Hour) {
		ws = append(ws, "There's no backup from the last 7 days. Download one, or turn on automatic backups.")
	}
	if o.Backup.LastError != "" {
		ws = append(ws, "The last automatic backup failed: "+o.Backup.LastError)
	}
	if msg := ad.app.Backups.FolderProblem(); msg != "" {
		ws = append(ws, "Check the backup folder "+ad.app.Backups.Dir()+": "+msg+".")
	}
	if locked, _ := ad.app.Limits.AdminCodeFail.Locked(codeLockKey); locked {
		ws = append(ws, "Someone has entered the right admin password with wrong authenticator codes many times, so only recovery codes work for now. If it wasn't you, change the admin password.")
	}
	if n, err := ad.app.Store.RecoveryCodesLeft(r.Context()); err == nil && n < 3 {
		ws = append(ws, fmt.Sprintf("Only %d recovery code%s left. Make new ones in Security.", n, plural(n)))
	}
	return ws
}

// publicPrefix reports whether a network includes public addresses.
func publicPrefix(p netip.Prefix) bool {
	if netutil.IsPublic(p.Addr()) {
		return true
	}
	// A wide network (such as 0.0.0.0/0) starting at a non-public address can still cover public ones.
	if p.Addr().Is4() {
		return p.Bits() < 8
	}
	return p.Bits() < 7
}

// serverAddresses lists the addresses devices should use.
func (ad *Admin) serverAddresses(r *http.Request) []string {
	c := ad.app.Config.Get()
	var out []string
	if c.TLS == config.TLSProxy && len(c.Addresses) > 0 {
		hosts, _ := config.ProofHosts(c.Addresses)
		for _, h := range hosts {
			out = append(out, "https://"+strings.TrimSuffix(h, ":443")+"/")
		}
		return out // devices can sign in only at these
	}
	if c.Domain != "" && c.TLS != config.TLSSelfSigned {
		out = append(out, "https://"+c.Domain+"/")
	}
	host := r.Host
	if host != "" {
		u := "https://" + host + "/"
		if len(out) == 0 || out[0] != u {
			out = append(out, u)
		}
	}
	return out
}

// ---- restart

func (ad *Admin) restart(w http.ResponseWriter, r *http.Request) {
	ad.mu.Lock()
	ad.restartPending = false
	ad.mu.Unlock()
	if ad.app.Restart != nil {
		// Restart once this response is sent.
		go func() {
			time.Sleep(500 * time.Millisecond)
			ad.app.Restart()
		}()
	}
	redirect(w, r, "/admin?done=restart")
}

// ---- users

func (ad *Admin) usersPage(w http.ResponseWriter, r *http.Request) {
	users, err := ad.app.Store.Accounts(r.Context())
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	d := ad.base(r, "Users", "users")
	d.Error = errorMessages[r.URL.Query().Get("error")]
	d.P = users
	ad.render(w, r, "users", d)
}

var errorMessages = map[string]string{
	"confirm":  "To delete an account, type its username exactly.",
	"notfound": "That item no longer exists.",
}

func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func (ad *Admin) userLock(lock bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := pathID(r)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if err := ad.app.Store.SetLocked(r.Context(), id, lock); errors.Is(err, store.ErrNotFound) {
			redirect(w, r, "/admin/users?error=notfound")
			return
		} else if err != nil {
			ad.fail(w, r, err)
			return
		}
		ad.app.Log.Info("admin changed an account's lock", "account", id, "locked", lock)
		if lock {
			redirect(w, r, "/admin/users?done=locked")
		} else {
			redirect(w, r, "/admin/users?done=unlocked")
		}
	}
}

func (ad *Admin) userDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	acc, err := ad.app.Store.AccountByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		redirect(w, r, "/admin/users?error=notfound")
		return
	} else if err != nil {
		ad.fail(w, r, err)
		return
	}
	if r.PostFormValue("confirm") != acc.Username {
		redirect(w, r, "/admin/users?error=confirm")
		return
	}
	if err := ad.app.Store.DeleteAccount(r.Context(), id, ""); err != nil {
		ad.fail(w, r, err)
		return
	}
	ad.app.Log.Info("admin deleted an account", "account", id)
	redirect(w, r, "/admin/users?done=deleted")
}

// ---- invites

type invitesData struct {
	Invites []inviteRow
}

type inviteRow struct {
	store.Invite
	Status string
	Active bool
}

func (ad *Admin) invitesPage(w http.ResponseWriter, r *http.Request) {
	list, err := ad.app.Store.Invites(r.Context())
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	now := ad.app.Now()
	rows := make([]inviteRow, 0, len(list))
	for _, i := range list {
		row := inviteRow{Invite: i}
		switch {
		case !i.UsedAt.IsZero():
			row.Status = "Used by " + i.UsedBy
		case now.After(i.Expires):
			row.Status = "Expired"
		default:
			row.Status, row.Active = "Waiting", true
		}
		rows = append(rows, row)
	}
	d := ad.base(r, "Invites", "invites")
	d.Error = errorMessages[r.URL.Query().Get("error")]
	d.P = invitesData{rows}
	ad.render(w, r, "invites", d)
}

type inviteCreated struct {
	Code    string
	Server  string
	Link    string
	QR      template.HTML
	Note    string
	Expires time.Time
	Pin     string
	Setup   bool
}

func (ad *Admin) inviteCreate(w http.ResponseWriter, r *http.Request) {
	setup := strings.HasPrefix(r.URL.Path, "/admin/setup/")
	note := strings.TrimSpace(r.PostFormValue("note"))
	if len([]rune(note)) > 80 {
		note = string([]rune(note)[:80])
	}
	days, err := strconv.Atoi(r.PostFormValue("days"))
	if err != nil || days < 1 || days > 30 {
		days = 7
	}
	code := cryptoutil.NewCode(4)
	expires := ad.app.Now().Add(time.Duration(days) * 24 * time.Hour)
	if _, err := ad.app.Store.CreateInvite(r.Context(), cryptoutil.SHA256(cryptoutil.NormaliseCode(code)), note, expires); err != nil {
		ad.fail(w, r, err)
		return
	}
	ad.app.Log.Info("admin created an invite", "days", days)
	addrs := ad.serverAddresses(r)
	server := addrs[0]
	pin := ""
	if ad.app.TLS != nil {
		info := ad.app.TLS.Info()
		u, _ := url.Parse(server)
		c := ad.app.Config.Get()
		if info.SelfSigned || (c.TLS == config.TLSACME && !strings.EqualFold(u.Hostname(), c.Domain)) {
			pin = ad.app.TLS.SelfInfo().SPKISHA256
		}
	}
	// The QR code carries the server, the code and, for a self-signed
	// certificate, its SPKI pin, so the device needn't ask about the fingerprint.
	q := url.Values{}
	q.Set("server", server)
	q.Set("invite", code)
	if pin != "" {
		q.Set("pin", "sha256/"+pin)
	}
	link := "saker-sync://join?" + q.Encode()
	qr, err := qrsvg.SVG(link, "QR code with the server address and invite code")
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	d := ad.base(r, "Invite created", "invites")
	d.P = inviteCreated{Code: code, Server: server, Link: link, QR: qr, Note: note, Expires: expires, Pin: pin, Setup: setup}
	ad.render(w, r, "invite-created", d)
}

func (ad *Admin) inviteRevoke(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := ad.app.Store.RevokeInvite(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		redirect(w, r, "/admin/invites?error=notfound")
		return
	} else if err != nil {
		ad.fail(w, r, err)
		return
	}
	redirect(w, r, "/admin/invites?done=revoked")
}

// ---- devices

func (ad *Admin) devicesPage(w http.ResponseWriter, r *http.Request) {
	ds, err := ad.app.Store.Devices(r.Context(), 0)
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	d := ad.base(r, "Devices", "devices")
	d.Error = errorMessages[r.URL.Query().Get("error")]
	d.P = ds
	ad.render(w, r, "devices", d)
}

func (ad *Admin) deviceRemove(w http.ResponseWriter, r *http.Request) {
	if err := ad.app.Store.AdminDeleteDevice(r.Context(), r.PathValue("id")); errors.Is(err, store.ErrNotFound) {
		redirect(w, r, "/admin/devices?error=notfound")
		return
	} else if err != nil {
		ad.fail(w, r, err)
		return
	}
	redirect(w, r, "/admin/devices?done=device-removed")
}

// ---- security

type securityData struct {
	Sessions      []sessionRow
	RecoveryLeft  int
	Networks      string
	NetworksEnv   bool
	Container     bool // in a container without SAKER_SYNC_ADMIN_NETWORKS: loopback only
	SignIns       []store.SignIn
	NewTOTP       template.HTML
	NewSecret     string
	NewCodes      []string
	PwChanged     time.Time
	MinLength     int
	ClientAddress string
}

type sessionRow struct {
	store.AdminSession
	Current bool
}

func (ad *Admin) securityData(r *http.Request) (securityData, error) {
	ctx := r.Context()
	var s securityData
	list, err := ad.app.Store.AdminSessions(ctx)
	if err != nil {
		return s, err
	}
	cur := sess(r)
	for _, x := range list {
		s.Sessions = append(s.Sessions, sessionRow{x, cryptoutil.Equal(x.IDHash, cur.IDHash)})
	}
	if s.RecoveryLeft, err = ad.app.Store.RecoveryCodesLeft(ctx); err != nil {
		return s, err
	}
	if s.SignIns, err = ad.app.Store.SignIns(ctx, 50); err != nil {
		return s, err
	}
	c := ad.app.Config.Get()
	s.Networks = strings.Join(c.AdminNetworks, "\n")
	s.NetworksEnv = ad.app.Config.FromEnv("SAKER_SYNC_ADMIN_NETWORKS")
	s.Container = ad.app.Container && !s.NetworksEnv
	if a, err := ad.app.Store.GetAdmin(ctx); err == nil {
		s.PwChanged = a.PwChanged
	}
	s.MinLength = minPassword
	s.ClientAddress = ad.app.ClientIP(r)
	return s, nil
}

func (ad *Admin) renderSecurity(w http.ResponseWriter, r *http.Request, errMsg string, mod func(*securityData)) {
	s, err := ad.securityData(r)
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	if mod != nil {
		mod(&s)
	}
	d := ad.base(r, "Security", "security")
	d.Error = errMsg
	d.P = s
	ad.render(w, r, "security", d)
}

func (ad *Admin) securityPage(w http.ResponseWriter, r *http.Request) {
	ad.renderSecurity(w, r, "", nil)
}

func (ad *Admin) passwordChange(w http.ResponseWriter, r *http.Request) {
	a, err := ad.app.Store.GetAdmin(r.Context())
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	// Like sign-in, the attempt is reserved before it's checked: against the
	// address or browser, and against the session, whose holder may have many addresses.
	key, sessionKey := ad.limitKey(r), "session:"+hex.EncodeToString(sess(r).IDHash)
	var dones []func(bool)
	defer func() {
		for _, d := range dones {
			d(false) // only the first call counts
		}
	}()
	for _, k := range []string{key, sessionKey} {
		done, ok, wait := ad.app.Limits.AdminFailIP.Begin(k)
		if !ok {
			ad.renderSecurity(w, r, tooMany(wait), nil)
			return
		}
		dones = append(dones, done)
	}
	cur := r.PostFormValue("current")
	ok, err := cryptoutil.VerifyPassword(r.Context(), cryptoutil.AdminSessionPool, a.PwHash, []byte(cur))
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	if !ok {
		for _, d := range dones {
			d(true)
		}
		ad.renderSecurity(w, r, "The current password is wrong.", nil)
		return
	}
	ad.app.Limits.AdminFailIP.Succeed(key)
	ad.app.Limits.AdminFailIP.Succeed(sessionKey)
	pw := r.PostFormValue("password")
	if msg := checkNewPassword(a.Username, pw, r.PostFormValue("confirm")); msg != "" {
		ad.renderSecurity(w, r, msg, nil)
		return
	}
	hash, err := cryptoutil.HashPassword(r.Context(), cryptoutil.AdminSessionPool, []byte(pw), cryptoutil.AdminParams)
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	// A new password signs out every other session.
	if err := ad.app.Store.SetAdminPassword(r.Context(), a.PwHash, hash, sess(r).IDHash); err != nil {
		ad.fail(w, r, err)
		return
	}
	if err := ad.renewSession(w, r, sess(r).LastAuth, hash); err != nil {
		ad.fail(w, r, err)
		return
	}
	ad.app.Log.Info("admin password changed")
	redirect(w, r, "/admin/security?done=password")
}

func (ad *Admin) pendingKey(r *http.Request) string { return string(sess(r).IDHash) }

// confirmed checks the password and code that a form on the security page
// carries. It answers when it returns false.
func (ad *Admin) confirmed(w http.ResponseWriter, r *http.Request) bool {
	cur, err := ad.app.Store.GetAdmin(r.Context())
	if err != nil {
		ad.fail(w, r, err)
		return false
	}
	a, msg, err := ad.checkCredentials(r, cryptoutil.AdminSessionPool, "admin re-entry", cur.Username, r.PostFormValue("current"), r.PostFormValue("code"))
	if err != nil {
		ad.fail(w, r, err)
		return false
	}
	if a == nil {
		ad.renderSecurity(w, r, msg, nil)
		return false
	}
	return true
}

func (ad *Admin) totpStart(w http.ResponseWriter, r *http.Request) {
	if !ad.confirmed(w, r) {
		return
	}
	secret, err := totp.NewSecret()
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	ad.mu.Lock()
	for k, p := range ad.pending {
		if ad.app.Now().Sub(p.created) > reauthWindow {
			delete(ad.pending, k)
		}
	}
	ad.pending[ad.pendingKey(r)] = pendingTOTP{secret, ad.app.Now()}
	ad.mu.Unlock()
	ad.renderNewTOTP(w, r, secret, "")
}

func (ad *Admin) renderNewTOTP(w http.ResponseWriter, r *http.Request, secret []byte, errMsg string) {
	name := "admin"
	if a, err := ad.app.Store.GetAdmin(r.Context()); err == nil {
		name = a.Username
	}
	qr, err := qrsvg.SVG(totp.URI("Saker Sync", name, secret), "QR code for your authenticator app")
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	ad.renderSecurity(w, r, errMsg, func(s *securityData) { s.NewTOTP, s.NewSecret = qr, totp.GroupedSecret(secret) })
}

func (ad *Admin) totpConfirm(w http.ResponseWriter, r *http.Request) {
	ad.mu.Lock()
	p, ok := ad.pending[ad.pendingKey(r)]
	ad.mu.Unlock()
	if !ok || ad.app.Now().Sub(p.created) > reauthWindow {
		ad.renderSecurity(w, r, "Start again: the new authenticator wasn't found.", nil)
		return
	}
	step, ok := totp.Verify(p.secret, r.PostFormValue("code"), ad.app.Now(), 0)
	if !ok {
		ad.renderNewTOTP(w, r, p.secret, "That code is wrong. Use the newest code from the new authenticator entry.")
		return
	}
	if err := ad.app.Store.SetAdminTOTP(r.Context(), ad.sealTOTP(p.secret), step, sess(r).IDHash); err != nil {
		ad.fail(w, r, err)
		return
	}
	ad.mu.Lock()
	delete(ad.pending, ad.pendingKey(r))
	ad.mu.Unlock()
	ad.app.Log.Info("admin authenticator replaced")
	redirect(w, r, "/admin/security?done=totp")
}

func (ad *Admin) recoveryRenew(w http.ResponseWriter, r *http.Request) {
	if !ad.confirmed(w, r) {
		return
	}
	codes, hashes := newRecoveryCodes()
	if err := ad.app.Store.ReplaceRecoveryCodes(r.Context(), hashes); err != nil {
		ad.fail(w, r, err)
		return
	}
	ad.app.Log.Info("admin recovery codes replaced")
	ad.renderSecurity(w, r, "", func(s *securityData) { s.NewCodes = codes; s.RecoveryLeft = len(codes) })
}

func (ad *Admin) signOutOthers(w http.ResponseWriter, r *http.Request) {
	if err := ad.app.Store.DeleteAdminSessionsExcept(r.Context(), sess(r).IDHash); err != nil {
		ad.fail(w, r, err)
		return
	}
	a, err := ad.app.Store.GetAdmin(r.Context())
	if err == nil {
		err = ad.renewSession(w, r, sess(r).LastAuth, a.PwHash)
	}
	if err != nil {
		ad.fail(w, r, err)
		return
	}
	redirect(w, r, "/admin/security?done=signed-out")
}

func (ad *Admin) networksSave(w http.ResponseWriter, r *http.Request) {
	nets := splitLines(r.PostFormValue("networks"))
	parsed, err := config.ParseNetworks(nets)
	if err != nil {
		ad.renderSecurity(w, r, err.Error()+".", nil)
		return
	}
	// Refuse a list that would lock out the admin making the change.
	if ip, _ := ad.app.ClientAddr(r); !netutil.Contains(parsed, ip) {
		ad.renderSecurity(w, r, "That list doesn't include the address you're using now ("+ip.String()+"), so you'd be locked out. Add it first.", nil)
		return
	}
	if err := ad.app.Config.Update(func(c *config.Config) { c.AdminNetworks = nets }); err != nil {
		ad.renderSecurity(w, r, err.Error()+".", nil)
		return
	}
	ad.app.Log.Info("admin networks changed")
	redirect(w, r, "/admin/security?done=networks")
}

// ---- backups

type backupsData struct {
	Status        backup.Status
	Dir           string
	Keep          int
	Interval      int
	HasPassphrase bool
	MinLength     int
}

func (ad *Admin) renderBackups(w http.ResponseWriter, r *http.Request, errMsg string) {
	c := ad.app.Config.Get()
	d := ad.base(r, "Backups", "backups")
	d.Error = errMsg
	d.P = backupsData{Status: ad.app.Backups.Status(r.Context()), Dir: ad.app.Backups.Dir(), Keep: c.BackupKeep,
		Interval: c.BackupInterval, HasPassphrase: ad.app.Backups.HasPassphrase(r.Context()), MinLength: backup.MinPassphrase}
	ad.render(w, r, "backups", d)
}

func (ad *Admin) backupsPage(w http.ResponseWriter, r *http.Request) { ad.renderBackups(w, r, "") }

func (ad *Admin) backupDownload(w http.ResponseWriter, r *http.Request) {
	pass := r.PostFormValue("passphrase")
	if pass != r.PostFormValue("confirm") {
		ad.renderBackups(w, r, "The two passphrases don't match.")
		return
	}
	key, err := backup.NewKey(pass)
	if err != nil {
		ad.renderBackups(w, r, "The passphrase must be at least 12 characters.")
		return
	}
	if err := ad.app.Backups.CheckSpace(""); err != nil {
		ad.renderBackups(w, r, "The backup can't be made: "+err.Error()+".")
		return
	}
	name := "saker-sync-" + time.Now().UTC().Format("20060102-150405") + backup.FileExt
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	rc := http.NewResponseController(w)
	rc.SetWriteDeadline(time.Now().Add(30 * time.Minute))
	if err := backup.Write(r.Context(), w, ad.app.Backups.Source(), key); err != nil {
		// Headers are sent; the truncated file fails to restore.
		ad.app.Log.Error("backup download failed", "err", err)
		return
	}
	ad.app.Backups.Record(r.Context(), "downloaded "+name)
	ad.app.Log.Info("backup downloaded")
}

func (ad *Admin) backupAuto(w http.ResponseWriter, r *http.Request) {
	dir := strings.TrimSpace(r.PostFormValue("dir"))
	keep, err1 := strconv.Atoi(r.PostFormValue("keep"))
	interval, err2 := strconv.Atoi(r.PostFormValue("interval"))
	if err1 != nil || err2 != nil || keep < 1 || keep > 1000 || interval < 0 || interval > 24*31 {
		ad.renderBackups(w, r, "Keep must be 1 to 1000 backups, and the interval 0 to 744 hours.")
		return
	}
	if dir != "" && !filepath.IsAbs(dir) {
		ad.renderBackups(w, r, "The backup folder must be a full path.")
		return
	}
	pass := r.PostFormValue("passphrase")
	if pass != "" {
		if pass != r.PostFormValue("confirm") {
			ad.renderBackups(w, r, "The two passphrases don't match.")
			return
		}
		if err := ad.app.Backups.SetPassphrase(r.Context(), pass); err != nil {
			ad.renderBackups(w, r, "The passphrase must be at least 12 characters.")
			return
		}
	} else if interval > 0 && !ad.app.Backups.HasPassphrase(r.Context()) {
		ad.renderBackups(w, r, "Choose a passphrase for automatic backups.")
		return
	}
	if dir == filepath.Join(ad.app.DataDir, "backups") {
		dir = ""
	}
	if err := ad.app.Config.Update(func(c *config.Config) { c.BackupDir, c.BackupKeep, c.BackupInterval = dir, keep, interval }); err != nil {
		ad.renderBackups(w, r, err.Error()+".")
		return
	}
	redirect(w, r, "/admin/backups?done=auto-backup")
}

func (ad *Admin) backupNow(w http.ResponseWriter, r *http.Request) {
	if _, err := ad.app.Backups.RunOnce(r.Context()); err != nil {
		ad.renderBackups(w, r, "The backup failed: "+err.Error()+".")
		return
	}
	redirect(w, r, "/admin/backups?done=backup-now")
}

// ---- settings

type settingsData struct {
	AccessData
	RecordKiB, BatchMiB, AccountMiB int64
	BatchRecords                    int
	Proxies                         string
	ProxiesEnv, LogEnv              bool
}

func (ad *Admin) renderSettings(w http.ResponseWriter, r *http.Request, errMsg string) {
	c := ad.app.Config.Get()
	d := ad.base(r, "Settings", "settings")
	d.Error = errMsg
	a := ad.accessData(r, false)
	d.P = settingsData{AccessData: a, RecordKiB: c.Limits.RecordBytes >> 10, BatchMiB: c.Limits.BatchBytes >> 20,
		AccountMiB: c.Limits.AccountBytes >> 20, BatchRecords: c.Limits.BatchRecords,
		Proxies: strings.Join(c.TrustedProxies, "\n"), ProxiesEnv: ad.app.Config.FromEnv("SAKER_SYNC_TRUSTED_PROXIES"),
		LogEnv: ad.app.Config.FromEnv("SAKER_SYNC_LOG_LEVEL")}
	ad.render(w, r, "settings", d)
}

func (ad *Admin) settingsPage(w http.ResponseWriter, r *http.Request) { ad.renderSettings(w, r, "") }

func formInt(r *http.Request, name string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue(name)), 10, 64)
	return n, err == nil && n > 0 && n < 1<<31
}

func (ad *Admin) settingsSave(w http.ResponseWriter, r *http.Request) {
	if r.PostFormValue("section") == "access" {
		if msg := ad.saveAccess(r); msg != "" {
			ad.renderSettings(w, r, msg)
			return
		}
		redirect(w, r, "/admin/settings?done=access")
		return
	}
	rec, ok1 := formInt(r, "recordKiB")
	batchN, ok2 := formInt(r, "batchRecords")
	batch, ok3 := formInt(r, "batchMiB")
	acct, ok4 := formInt(r, "accountMiB")
	if !ok1 || !ok2 || !ok3 || !ok4 {
		ad.renderSettings(w, r, "Limits must be whole numbers above zero.")
		return
	}
	reg := r.PostFormValue("registration")
	proxies := splitLines(r.PostFormValue("proxies"))
	level := r.PostFormValue("logLevel")
	err := ad.app.Config.Update(func(c *config.Config) {
		c.Registration = reg
		c.Limits = config.Limits{RecordBytes: rec << 10, BatchRecords: int(batchN), BatchBytes: batch << 20, AccountBytes: acct << 20}
		c.TrustedProxies = proxies
		c.LogLevel = level
		c.UpdateCheck = r.PostFormValue("updateCheck") == "on"
	})
	if err != nil {
		ad.renderSettings(w, r, "Those settings can't be used: "+err.Error()+".")
		return
	}
	ad.app.Log.Info("admin changed settings")
	redirect(w, r, "/admin/settings?done=settings")
}

// ---- update check (reports only; never installs)

type updateState struct {
	Checked time.Time
	Latest  string
	URL     string
	Newer   bool
	Error   string
}

// ReleasesURL lists the server repository's releases.
var ReleasesURL = "https://api.github.com/repos/Nebyular/saker-sync-server/releases?per_page=50"

// ReleaseTagPrefix marks release tags (vX.Y.Z).
const ReleaseTagPrefix = "v"

func (ad *Admin) checkUpdate() updateState {
	ad.mu.Lock()
	st := ad.update
	stale := time.Since(st.Checked) > 12*time.Hour
	if stale {
		ad.update.Checked = time.Now() // one check at a time
	}
	ad.mu.Unlock()
	if stale {
		go func() {
			res := fetchLatest(ad.app.Version)
			ad.mu.Lock()
			ad.update = res
			ad.mu.Unlock()
		}()
	}
	return st
}

func fetchLatest(current string) updateState {
	st := updateState{Checked: time.Now()}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
	}}
	req, _ := http.NewRequest(http.MethodGet, ReleasesURL, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "saker-sync-server")
	resp, err := client.Do(req)
	if err != nil {
		st.Error = "couldn't reach GitHub"
		return st
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		st.Error = fmt.Sprintf("GitHub answered %d", resp.StatusCode)
		return st
	}
	var rels []struct {
		Tag        string `json:"tag_name"`
		URL        string `json:"html_url"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&rels); err != nil {
		st.Error = "unexpected answer from GitHub"
		return st
	}
	for _, rel := range rels {
		if rel.Draft || rel.Prerelease || !strings.HasPrefix(rel.Tag, ReleaseTagPrefix) {
			continue
		}
		v := strings.TrimPrefix(rel.Tag, ReleaseTagPrefix)
		if st.Latest == "" || versionLess(st.Latest, v) {
			st.Latest = v
			if strings.HasPrefix(rel.URL, "https://github.com/") {
				st.URL = rel.URL
			}
		}
	}
	st.Newer = st.Latest != "" && versionLess(current, st.Latest)
	return st
}

// versionLess compares dotted numeric versions; anything after '-' or '+' is ignored.
func versionLess(a, b string) bool {
	parse := func(s string) [3]int {
		s, _, _ = strings.Cut(s, "-")
		s, _, _ = strings.Cut(s, "+")
		var v [3]int
		for i, p := range strings.SplitN(s, ".", 3) {
			v[i], _ = strconv.Atoi(p)
		}
		return v
	}
	x, y := parse(a), parse(b)
	for i := range x {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return false
}
