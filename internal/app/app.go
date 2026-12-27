// Package app holds the state shared by the API and the admin web app, and the
// middleware every response passes through.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/Nebyular/saker-sync-server/internal/backup"
	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
	"github.com/Nebyular/saker-sync-server/internal/netutil"
	"github.com/Nebyular/saker-sync-server/internal/ratelimit"
	"github.com/Nebyular/saker-sync-server/internal/store"
	"github.com/Nebyular/saker-sync-server/internal/tlsconf"
)

// Limits on sign-in and similar endpoints (spec 7.3 and 10.5).
type Limits struct {
	PreloginIP      *ratelimit.Limiter
	SignInIP        *ratelimit.Limiter
	SignInNet       *ratelimit.Limiter // sign-ins per IPv6 /48
	SignInIPFail    *ratelimit.Lockout
	SignInNetFail   *ratelimit.Lockout // failures per IPv6 /48, so one site can't fill the tables above
	SignInAccount   *ratelimit.Lockout // per username and client address: 10 failures in 10 minutes lock 15 minutes, doubling
	SignInUserSlow  *ratelimit.Lockout // per username, any address: only slows sign-ins down
	AccountAuthFail *ratelimit.Lockout // per account and device, for requests with a session
	AccountChanges  *ratelimit.Limiter // passphrase changes and deletions per account
	SpaceDeletes    *ratelimit.Limiter // per account
	AccountsIP      *ratelimit.Limiter
	AccountsNet     *ratelimit.Limiter // per IPv6 /48
	InviteFail      *ratelimit.Lockout
	InviteNetFail   *ratelimit.Lockout // per IPv6 /48
	InviteUse       *ratelimit.Limiter // per invite code
	BadTokenIP      *ratelimit.Lockout // unknown bearer tokens per address
	BadTokenNet     *ratelimit.Lockout // the same per IPv6 /48, so one site can't fill BadTokenIP
	AdminIP         *ratelimit.Limiter
	AdminFailIP     *ratelimit.Lockout
	AdminFailUser   *ratelimit.Lockout // per admin username, any address: only slows sign-ins down
	AdminCodeFail   *ratelimit.Lockout // right password but wrong authenticator code, any address: locks authenticator codes, not recovery codes
	SetupFail       *ratelimit.Lockout
	APIAccount      *ratelimit.Limiter
}

// NewLimits returns the default limits.
func NewLimits() *Limits {
	return &Limits{
		PreloginIP:      ratelimit.NewLimiter(2*time.Second, 30),
		SignInIP:        ratelimit.NewLimiter(6*time.Second, 10),
		SignInNet:       ratelimit.NewLimiter(time.Second, 60),
		SignInNetFail:   ratelimit.NewLockout(200, 10*time.Minute, 15*time.Minute, 24*time.Hour),
		SignInIPFail:    ratelimit.NewLockout(20, 10*time.Minute, 15*time.Minute, 24*time.Hour),
		SignInAccount:   ratelimit.NewLockout(10, 10*time.Minute, 15*time.Minute, 24*time.Hour),
		SignInUserSlow:  ratelimit.NewLockout(50, time.Hour, time.Hour, 24*time.Hour),
		AccountAuthFail: ratelimit.NewLockout(5, time.Hour, 15*time.Minute, 24*time.Hour),
		AccountChanges:  ratelimit.NewLimiter(12*time.Minute, 5),
		SpaceDeletes:    ratelimit.NewLimiter(5*time.Second, 30),
		AccountsNet:     ratelimit.NewLimiter(time.Minute, 60),
		InviteNetFail:   ratelimit.NewLockout(50, time.Hour, 15*time.Minute, 24*time.Hour),
		AccountsIP:      ratelimit.NewLimiter(6*time.Minute, 10),
		InviteFail:      ratelimit.NewLockout(5, time.Hour, 15*time.Minute, 24*time.Hour),
		InviteUse:       ratelimit.NewLimiter(10*time.Second, 5),
		BadTokenIP:      ratelimit.NewLockout(20, 10*time.Minute, 15*time.Minute, 24*time.Hour),
		BadTokenNet:     ratelimit.NewLockout(200, 10*time.Minute, 15*time.Minute, 24*time.Hour),
		AdminIP:         ratelimit.NewLimiter(6*time.Second, 10),
		AdminFailIP:     ratelimit.NewLockout(5, 15*time.Minute, 15*time.Minute, 24*time.Hour),
		AdminFailUser:   ratelimit.NewLockout(10, 10*time.Minute, 15*time.Minute, 24*time.Hour),
		AdminCodeFail:   ratelimit.NewLockout(10, 24*time.Hour, 15*time.Minute, 24*time.Hour),
		SetupFail:       ratelimit.NewLockout(5, 15*time.Minute, 15*time.Minute, 24*time.Hour),
		APIAccount:      ratelimit.NewLimiter(50*time.Millisecond, 300),
	}
}

// App is the running server's shared state.
type App struct {
	serving atomic.Pointer[serving]
	Store   *store.Store
	Config  *config.Store
	DataDir string
	Secret  []byte
	Log     *slog.Logger
	Version string
	TLS     *tlsconf.Provider
	Limits  *Limits
	Now     func() time.Time
	Backups *backup.Auto
	Level   *slog.LevelVar // log level, follows the configuration

	// Restart asks the server to restart its listeners with the current configuration.
	Restart func()

	// Container is set when running in a container (see InContainer).
	Container bool
	proxyWarn sync.Once
	anon      anonLog
	inFlight  inFlight

	// DiskSpace reports free and total bytes of the data folder's disk (diskfree.Space; replaceable in tests).
	DiskSpace func(path string) (avail, total uint64, err error)

	mu        sync.Mutex
	diskAt    time.Time
	diskLow   bool
	setupHash []byte // SHA-256 of the one-time setup code; nil once used or before it's made
}

// SecretFile is the server secret's file name in the data folder.
const SecretFile = "secret.key"

// LoadSecret reads or creates the 32-byte server secret.
func LoadSecret(dataDir string) ([]byte, error) {
	p := filepath.Join(dataDir, SecretFile)
	b, err := os.ReadFile(p)
	if err == nil {
		if len(b) != 32 {
			return nil, fmt.Errorf("%s: wrong length", p)
		}
		return b, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	b = cryptoutil.RandomBytes(32)
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return nil, err
	}
	return b, f.Close()
}

// Key derives a purpose-specific key from the server secret.
func (a *App) Key(purpose string) []byte { return cryptoutil.Derive(a.Secret, purpose) }

// NewSetupCode makes a fresh one-time setup code and returns it for the log.
func (a *App) NewSetupCode() string {
	code := cryptoutil.NewCode(4)
	a.mu.Lock()
	a.setupHash = cryptoutil.SHA256(cryptoutil.NormaliseCode(code))
	a.mu.Unlock()
	return code
}

// CheckSetupCode compares a typed setup code in constant time.
func (a *App) CheckSetupCode(code string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.setupHash == nil {
		return false
	}
	return cryptoutil.Equal(a.setupHash, cryptoutil.SHA256(cryptoutil.NormaliseCode(code)))
}

// EndSetupCode invalidates the setup code.
func (a *App) EndSetupCode() {
	a.mu.Lock()
	a.setupHash = nil
	a.mu.Unlock()
}

// ClientAddr returns the request's client address, honouring trusted proxies.
// ok is false when a trusted proxy sent no usable forwarded address.
func (a *App) ClientAddr(r *http.Request) (netip.Addr, bool) {
	trusted, _ := config.ParseNetworks(a.netConfig().TrustedProxies)
	return netutil.ClientAddr(r, trusted)
}

// ClientIP is the client address as text, for logs.
func (a *App) ClientIP(r *http.Request) string {
	ip, _ := a.ClientAddr(r)
	if !ip.IsValid() {
		return "unknown"
	}
	return ip.String()
}

// IPKey is the rate-limit key for the client.
func (a *App) IPKey(r *http.Request) string {
	ip, _ := a.ClientAddr(r)
	if !ip.IsValid() {
		return "unknown"
	}
	return ratelimit.IPKey(ip)
}

// NetKey is the coarser rate-limit key for the client: its IPv6 /48, or "" for IPv4.
func (a *App) NetKey(r *http.Request) string {
	ip, _ := a.ClientAddr(r)
	if !ip.IsValid() {
		return ""
	}
	return ratelimit.NetKey(ip)
}

// WideKey is a key for the client's network: IPv6 /48 or IPv4 /24.
func (a *App) WideKey(r *http.Request) string {
	ip, _ := a.ClientAddr(r)
	if !ip.IsValid() {
		return "unknown"
	}
	return wideKey(ip)
}

func wideKey(ip netip.Addr) string {
	if k := ratelimit.NetKey(ip); k != "" {
		return "net:" + k
	}
	p, _ := ip.Unmap().Prefix(24)
	return "net:" + p.String()
}

// serving is how the running listeners take connections.
type serving struct {
	tls     string
	proxies []string
}

// Serving notes the connection settings that the listeners were started with.
func (a *App) Serving(c config.Config) {
	a.serving.Store(&serving{c.TLS, c.TrustedProxies})
}

// netConfig returns the configuration with the connection settings that apply
// to requests now: a new connection mode, and the proxies saved with it, wait
// for the listeners' restart, so that saving them doesn't cut the admin off.
func (a *App) netConfig() config.Config {
	c, s := a.Config.Get(), a.serving.Load()
	switch {
	case s == nil:
	case s.tls != c.TLS:
		c.TLS, c.TrustedProxies = s.tls, s.proxies
	case !slices.Equal(s.proxies, c.TrustedProxies):
		a.Serving(c) // proxies alone change at once
	}
	return c
}

// SpeaksV2 reports whether the server can check version 2's proofs: behind a
// reverse proxy it needs the addresses devices use.
func (a *App) SpeaksV2() bool {
	c := a.netConfig()
	return c.TLS != config.TLSProxy || len(c.Addresses) > 0
}

// OwnAddress reports whether a proof was made for this server (spec v2, 7.3):
// for a key it presents or, behind a reverse proxy, for an address its admin entered.
func (a *App) OwnAddress(host string, spki []byte) bool {
	c := a.netConfig()
	if c.TLS != config.TLSProxy {
		return a.TLS != nil && a.TLS.Presents(spki)
	}
	hosts, err := config.ProofHosts(c.Addresses)
	return err == nil && slices.Contains(hosts, host)
}

// AdminAllowed reports whether the client may reach /admin.
func (a *App) AdminAllowed(r *http.Request) bool {
	c := a.netConfig()
	trusted, _ := config.ParseNetworks(c.TrustedProxies)
	allowed, _ := config.ParseNetworks(c.AdminNetworks)
	if a.Container && !a.Config.FromEnv("SAKER_SYNC_ADMIN_NETWORKS") {
		// In a container, the addresses the server sees may be rewritten by the
		// container network, so only loopback (docker exec, a sidecar) is
		// trusted until SAKER_SYNC_ADMIN_NETWORKS names the admin's networks.
		allowed = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	}
	peer := netutil.PeerAddr(r)
	if len(trusted) == 0 || !netutil.Contains(trusted, peer) {
		// Behind a reverse proxy, only the proxies may reach the admin pages
		// (ProxyGate already refuses everyone else; this is a second check).
		if c.TLS == config.TLSProxy {
			return false
		}
		// Not from a trusted proxy. If it carries forwarded headers anyway, it may
		// be an unconfigured proxy relaying the internet from a private address:
		// refuse rather than trust the peer address.
		if netutil.HasForwardHeaders(r) {
			return false
		}
	}
	ip, ok := netutil.ClientAddr(r, trusted)
	return ok && ip.IsValid() && netutil.Contains(allowed, ip)
}

// ProxyGate refuses requests whose client address can't be known:
//   - from a trusted proxy that sent no usable X-Forwarded-For (400, in every
//     mode), rather than counting them against the proxy's own address or a
//     shared "unknown" one;
//   - in proxy mode, from anyone but a trusted proxy (403). The listener
//     already drops such connections; loopback gets through only so that
//     "saker-sync healthcheck" can read GET /v1/info, which is public anyway.
func (a *App) ProxyGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := a.netConfig()
		trusted, _ := config.ParseNetworks(c.TrustedProxies)
		peer := netutil.PeerAddr(r)
		switch {
		case netutil.Contains(trusted, peer):
			ip, ok := netutil.ClientAddr(r, trusted)
			if ok {
				// The listener's caps count the proxy's connections, so clients
				// behind one are capped here, by their requests in progress.
				done, room := a.inFlight.begin(ip, c.MaxConnections)
				if !room {
					w.Header().Set("Retry-After", "5")
					gateError(w, http.StatusTooManyRequests, "rate-limited", "Too many requests at once. Try again later.")
					return
				}
				defer done()
			} else {
				a.proxyWarn.Do(func() {
					a.Log.Warn("a trusted proxy sent no usable X-Forwarded-For; such requests are refused. " +
						"Make the proxy set it to the client's address (nginx: proxy_set_header X-Forwarded-For $remote_addr;)")
				})
				gateError(w, http.StatusBadRequest, "invalid", "The reverse proxy in front of this server sent no usable "+
					"X-Forwarded-For header, so the client's address is unknown. The server's administrator must configure "+
					"the proxy to set X-Forwarded-For.")
				return
			}
		case c.TLS == config.TLSProxy:
			if !(peer.IsLoopback() && r.URL.Path == "/v1/info" && (r.Method == http.MethodGet || r.Method == http.MethodHead)) {
				w.Header().Set("Connection", "close")
				gateError(w, http.StatusForbidden, "forbidden", "This server is set up behind a reverse proxy and "+
					"answers only its trusted proxies.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// PerAddress is how many of n connections (or, behind a proxy, requests in
// progress) one client address (IPv6: one /64) may hold, so one client can't
// take every one.
func PerAddress(n int) int { return max(n/16, 8) }

// PerNetwork is the same for one network (IPv6 /48, IPv4 /24), so a few
// neighbouring addresses can't take every one.
func PerNetwork(n int) int { return max(n/4, 16) }

// inFlight counts requests in progress per client behind a proxy.
type inFlight struct {
	mu sync.Mutex
	n  map[string]int
}

func (f *inFlight) begin(ip netip.Addr, total int) (done func(), ok bool) {
	addr, network := ratelimit.IPKey(ip), wideKey(ip)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n[addr] >= PerAddress(total) || f.n[network] >= PerNetwork(total) {
		return nil, false
	}
	if f.n == nil {
		f.n = map[string]int{}
	}
	f.n[addr]++
	f.n[network]++
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, k := range []string{addr, network} {
			if f.n[k]--; f.n[k] <= 0 {
				delete(f.n, k)
			}
		}
	}, true
}

// anonLog limits log lines that anyone can cause, so a flood of requests can't
// fill the disk with them.
type anonLog struct {
	once    sync.Once
	l       *rate.Limiter
	mu      sync.Mutex
	skipped int
}

// Lines anyone can cause: a burst, then so many per second.
const (
	anonLogBurst  = 200
	anonLogPerSec = 5
)

// LogAnon logs something anyone can cause, unless there has been a flood of
// such lines; the next line logged says how many were left out.
func (a *App) LogAnon(lvl slog.Level, msg string, attrs ...any) {
	if !a.Log.Enabled(context.Background(), lvl) {
		return
	}
	a.anon.once.Do(func() { a.anon.l = rate.NewLimiter(anonLogPerSec, anonLogBurst) })
	a.anon.mu.Lock()
	if !a.anon.l.Allow() {
		a.anon.skipped++
		a.anon.mu.Unlock()
		return
	}
	skipped := a.anon.skipped
	a.anon.skipped = 0
	a.anon.mu.Unlock()
	if skipped > 0 {
		attrs = append(attrs, "linesLeftOut", skipped)
	}
	a.Log.Log(context.Background(), lvl, msg, attrs...)
}

// logMethod is a request's method for the log: clients can send any text as one.
func logMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions, http.MethodPatch:
		return m
	}
	return "other"
}

func gateError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": code, "message": msg})
}

// InContainer reports whether the server runs in a container: the image sets
// SAKER_SYNC_CONTAINER=1, and Docker and Podman leave marker files.
func InContainer(getenv func(string) string) bool {
	if getenv("SAKER_SYNC_CONTAINER") == "1" {
		return true
	}
	if runtime.GOOS == "windows" {
		return false // any user can create those files there
	}
	for _, f := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(f); err == nil {
			return true
		}
	}
	return false
}

// Ctx is per-request information for the access log.
type Ctx struct {
	AccountID int64
	Route     string
}

type ctxKey struct{}

// Info returns the request's log information.
func Info(ctx context.Context) *Ctx {
	if c, ok := ctx.Value(ctxKey{}).(*Ctx); ok {
		return c
	}
	return &Ctx{}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(s int) {
	if w.status == 0 {
		w.status = s
	}
	w.ResponseWriter.WriteHeader(s)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// APICSP is the policy for everything but the admin pages.
const APICSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// AdminCSP is the admin pages' policy: own resources only, no inline script or style.
const AdminCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; " +
	"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// Middleware adds the security headers to every response and writes the access
// log (method, route pattern, status, account id, time; never bodies or secrets).
func (a *App) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		// Not no-referrer: browsers then send "Origin: null" with forms, which the admin's
		// cross-site check refuses. same-origin still tells other sites nothing.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
		h.Set("Cache-Control", "no-store")
		if r.ProtoMajor == 1 && len(r.TransferEncoding) > 0 {
			// A request may also have had a Content-Length, which net/http drops. A proxy
			// that went by it would see the rest differently (RFC 9112, section 6.1).
			h.Set("Connection", "close")
		}
		if r.URL.Path == "/admin" || strings.HasPrefix(r.URL.Path, "/admin/") {
			h.Set("Content-Security-Policy", AdminCSP)
		} else {
			h.Set("Content-Security-Policy", APICSP)
		}
		info := &Ctx{}
		sw := &statusWriter{ResponseWriter: w}
		req := r.WithContext(context.WithValue(r.Context(), ctxKey{}, info))
		next.ServeHTTP(sw, req)
		route := info.Route
		if route == "" {
			route = req.Pattern // set by the ServeMux on this request
		}
		if route == "" {
			route = "unmatched"
		}
		lvl := slog.LevelInfo
		if sw.status >= 500 {
			lvl = slog.LevelError
		}
		attrs := []any{"method", logMethod(r.Method), "route", route, "status", sw.status, "ms", time.Since(start).Milliseconds()}
		if info.AccountID != 0 {
			a.Log.Log(r.Context(), lvl, "request", append(attrs, "account", info.AccountID)...)
			return
		}
		a.LogAnon(lvl, "request", attrs...)
	})
}

// LowDisk reports whether the data folder's disk has less free space than
// the configured minimum (or 5% of the disk, whichever is less), so writes
// must be refused. The answer is cached for ten seconds.
func (a *App) LowDisk() bool {
	min := uint64(a.Config.Get().MinFreeMiB) << 20
	if min == 0 || a.DiskSpace == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if time.Since(a.diskAt) < 10*time.Second {
		return a.diskLow
	}
	a.diskAt = time.Now()
	avail, total, err := a.DiskSpace(a.DataDir)
	if err != nil {
		a.diskLow = false // can't tell; don't stop the server for it
		return false
	}
	if pct := total / 20; pct < min {
		min = pct
	}
	low := avail < min
	if low && !a.diskLow {
		a.Log.Error("the data disk is almost full: refusing writes until space is freed", "freeMiB", avail>>20)
	}
	a.diskLow = low
	return low
}

// ResetDiskCache forgets the cached disk check (tests).
func (a *App) ResetDiskCache() { a.mu.Lock(); a.diskAt = time.Time{}; a.mu.Unlock() }
