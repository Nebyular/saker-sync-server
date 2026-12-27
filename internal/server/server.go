// Package server assembles and runs the Saker Sync server: data folder, config,
// database, listeners (restartable after connection changes), purging and
// automatic backups.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/admin"
	"github.com/Nebyular/saker-sync-server/internal/api"
	"github.com/Nebyular/saker-sync-server/internal/app"
	"github.com/Nebyular/saker-sync-server/internal/backup"
	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/datadir"
	"github.com/Nebyular/saker-sync-server/internal/diskfree"
	"github.com/Nebyular/saker-sync-server/internal/flock"
	"github.com/Nebyular/saker-sync-server/internal/netutil"
	"github.com/Nebyular/saker-sync-server/internal/purge"
	"github.com/Nebyular/saker-sync-server/internal/ratelimit"
	"github.com/Nebyular/saker-sync-server/internal/store"
	"github.com/Nebyular/saker-sync-server/internal/tlsconf"
)

// DBFile is the database's name in the data folder.
const DBFile = "sync.db"

// Event-stream limits (spec 10.5).
const (
	StreamsPerAccount = 8
	StreamsTotal      = 256
)

// Options configure Run.
type Options struct {
	DataDir string
	Version string
	Log     io.Writer           // where logs go (stderr by default)
	Getenv  func(string) string // environment lookups (os.Getenv by default)
	// Ready, if set, is called with the bound address once the server listens.
	Ready func(addr net.Addr)
}

// Handler builds the HTTP handler for an app: the API at /v1/ and /v2/, the admin app at
// /admin, nothing else. Every response goes through the security-header and
// logging middleware.
func Handler(a *app.App, hub *api.Hub) (http.Handler, error) {
	ad, err := admin.New(a)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	h := api.New(a, hub)
	mux.Handle("/v1/", h)
	mux.Handle("/v2/", h)
	mux.Handle("/admin", ad)
	mux.Handle("/admin/", ad)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Connection", "close") // nothing here needs the connection, or a request body
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "Saker Sync Server. Add this address in Saker's Sync settings.\n")
	})
	return a.Middleware(a.ProxyGate(mux)), nil
}

// Open prepares the data folder and returns the app, ready to serve, and a
// close function. It doesn't listen.
func Open(opts Options) (*app.App, func(), error) {
	if opts.Getenv == nil {
		opts.Getenv = os.Getenv
	}
	if opts.Log == nil {
		opts.Log = os.Stderr
	}
	if err := datadir.Ensure(opts.DataDir); err != nil {
		return nil, nil, err
	}
	lock, err := flock.Acquire(filepath.Join(opts.DataDir, ".lock"))
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*app.App, func(), error) { lock.Release(); return nil, nil, err }
	cfg, err := config.Load(opts.DataDir, opts.Getenv)
	if err != nil {
		return fail(err)
	}
	if _, err := os.Stat(filepath.Join(opts.DataDir, "config.json")); errors.Is(err, os.ErrNotExist) {
		if err := cfg.Save(); err != nil {
			return fail(err)
		}
	}
	level := new(slog.LevelVar)
	logger := slog.New(slog.NewTextHandler(opts.Log, &slog.HandlerOptions{Level: level}))
	setLevel(level, cfg.Get().LogLevel)
	secret, err := app.LoadSecret(opts.DataDir)
	if err != nil {
		return fail(err)
	}
	st, err := store.Open(filepath.Join(opts.DataDir, DBFile))
	if err != nil {
		return fail(err)
	}
	config.LocalNetworks = cachedLocalNetworks()
	a := &app.App{Store: st, Config: cfg, DataDir: opts.DataDir, Secret: secret, Log: logger, Version: opts.Version,
		Container: app.InContainer(opts.Getenv), DiskSpace: diskfree.Space,
		Limits: app.NewLimits(), Now: time.Now}
	a.Backups = &backup.Auto{Store: st, Config: cfg, DataDir: opts.DataDir, SealKey: a.Key("automatic backups"),
		Version: opts.Version, Log: logger, DiskSpace: diskfree.Space}
	a.Level = level
	return a, func() { st.Close(); lock.Release() }, nil
}

func setLevel(v *slog.LevelVar, s string) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(s)); err == nil {
		v.Set(l)
	}
}

// Run serves until ctx ends.
func Run(ctx context.Context, opts Options) error {
	if opts.Log == nil {
		opts.Log = os.Stderr
	}
	a, closeApp, err := Open(opts)
	if err != nil {
		return err
	}
	defer closeApp()
	log := a.Log
	log.Info("Saker Sync Server starting", "version", a.Version, "data", opts.DataDir)

	done, err := a.Store.SetupDone(ctx)
	if err != nil {
		return err
	}
	if !done {
		code := a.NewSetupCode()
		// The code goes only into the banner (the one secret the log carries on
		// purpose, until setup is done); the structured log line omits it.
		c, fingerprint := a.Config.Get(), ""
		if c.TLS == config.TLSSelfSigned || c.TLS == config.TLSACME {
			_, info, err := tlsconf.SelfSigned(opts.DataDir, c.Domain, log)
			if err != nil {
				return fmt.Errorf("certificates: %w", err)
			}
			fingerprint = info.SHA256
		}
		announceSetup(opts.Log, c, code, fingerprint, a.Container && !a.Config.FromEnv("SAKER_SYNC_ADMIN_NETWORKS"))
		log.Info("setup needed: open the setup address and enter the setup code printed above")
	}

	bg, stopBG := context.WithCancel(ctx)
	defer stopBG()
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); purge.Loop(bg, a) }()
	go func() { defer wg.Done(); a.Backups.Loop(bg) }()
	go func() {
		defer wg.Done()
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for n := 1; ; n++ {
			select {
			case <-bg.Done():
				return
			case <-t.C:
				setLevel(a.Level, a.Config.Get().LogLevel)
				if n%6 == 0 {
					a.Store.MaintainWAL(bg)
				}
			}
		}
	}()
	defer wg.Wait()
	defer stopBG()

	restart := make(chan struct{}, 1)
	a.Restart = func() {
		select {
		case restart <- struct{}{}:
		default:
		}
	}
	for {
		err := serveOnce(ctx, a, opts, restart)
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			log.Info("Saker Sync Server stopped")
			return nil
		}
		log.Info("restarting listeners with the new connection settings")
	}
}

// serveOnce runs the listeners until ctx ends (returns nil) or a restart is asked for (returns nil).
func serveOnce(ctx context.Context, a *app.App, opts Options, restart <-chan struct{}) error {
	c := a.Config.Get()
	prov, err := tlsconf.New(c, opts.DataDir, a.Log)
	if err != nil {
		return fmt.Errorf("certificates: %w", err)
	}
	a.TLS = prov
	if info := prov.Info(); info.SPKISHA256 != "" {
		a.Log.Info("certificate", "mode", c.TLS, "spki-sha256", info.SPKISHA256, "expires", info.NotAfter.Format(time.DateOnly))
	}
	if p, _ := config.ParseNetworks(c.TrustedProxies); c.TLS == config.TLSProxy && len(p) == 0 {
		return config.ErrProxyWithoutTrusted // config.Load refuses this too
	}
	if host, _, err := net.SplitHostPort(c.Addr); err == nil && c.TLS == config.TLSProxy {
		if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
			a.Log.Warn("PLAIN HTTP ON EVERY ADDRESS: proxy mode is listening on "+c.Addr+
				"; only the trusted proxies are answered, but keep this port reachable only by your reverse proxy (firewall or a private container network)", "addr", c.Addr)
		}
	}
	adminNets, _ := config.ParseNetworks(c.AdminNetworks)
	for _, p := range adminNets {
		if p.Addr().IsGlobalUnicast() && !p.Addr().IsPrivate() || p.Bits() == 0 {
			a.Log.Warn("the admin pages can be reached from public addresses", "network", p.String())
		}
	}
	a.Serving(c)
	hub := api.NewHub(StreamsPerAccount, StreamsTotal)
	h, err := Handler(a, hub)
	if err != nil {
		return err
	}
	srv := NewHTTPServer(h, prov.TLSConfig(), a.Log)
	srv.RegisterOnShutdown(hub.Close)
	ln, err := listen(ctx, c.Addr)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", c.Addr, err)
	}
	if c.TLS == config.TLSProxy {
		// Plain HTTP for the proxies only (and loopback, for the health check).
		ln = netutil.PeerFilter(ln, func(p netip.Addr) bool {
			trusted, _ := config.ParseNetworks(a.Config.Get().TrustedProxies)
			return p.IsLoopback() || netutil.Contains(trusted, p)
		})
	}
	ln = LimitListener(ln, c.MaxConnections, PerAddressConnections(c.MaxConnections), PerNetworkConnections(c.MaxConnections), func(ip netip.Addr) bool {
		// Behind a proxy every client arrives from the proxy, so it isn't capped per address.
		c := a.Config.Get()
		if c.TLS == config.TLSProxy && ip.IsLoopback() {
			return true
		}
		trusted, _ := config.ParseNetworks(c.TrustedProxies)
		for _, p := range trusted {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	})
	srv.ConnState = ln.(interface {
		ConnState(net.Conn, http.ConnState)
	}).ConnState
	errc := make(chan error, 2)
	scheme := "https"
	plain := srv.TLSConfig == nil // read before Serve, which sets up HTTP/2 in it
	go func() {
		if !plain {
			errc <- srv.ServeTLS(ln, "", "")
		} else {
			errc <- srv.Serve(ln)
		}
	}()
	if plain {
		scheme = "http (behind a reverse proxy)"
	}
	a.Log.Info("listening", "addr", ln.Addr().String(), "scheme", scheme)
	if opts.Ready != nil {
		opts.Ready(ln.Addr())
	}
	var httpSrv *http.Server
	if hh := prov.HTTPHandler(); hh != nil && c.HTTPAddr != "" {
		httpSrv = &http.Server{Addr: c.HTTPAddr, Handler: hh, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second,
			WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8 << 10,
			ErrorLog: log.New(io.Discard, "", 0)}
		hl, err := listen(ctx, c.HTTPAddr)
		if err != nil {
			srv.Close()
			return fmt.Errorf("listening on %s for ACME: %w", c.HTTPAddr, err)
		}
		// It only answers challenges and redirects, so a few short connections are enough.
		httpSrv.SetKeepAlivesEnabled(false)
		hl = LimitListener(hl, 64, 8, 16, nil)
		httpSrv.ConnState = hl.(*limitListener).ConnState
		go func() { errc <- httpSrv.Serve(hl) }()
		a.Log.Info("listening for ACME http-01 challenges", "addr", hl.Addr().String())
	}
	var serveErr error
	select {
	case <-ctx.Done():
	case <-restart:
	case serveErr = <-errc:
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	hub.Close()
	srv.Shutdown(sctx)
	if httpSrv != nil {
		httpSrv.Shutdown(sctx)
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return nil
}

// NewHTTPServer applies the timeouts and size limits of spec 10.5.
func NewHTTPServer(h http.Handler, tc *tls.Config, l *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		TLSConfig:         tc,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second, // event streams lift this per write
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		// Connections are capped, so requests on one connection must be too; and
		// HTTP/2 connections that stop answering or reading are closed.
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 32, SendPingTimeout: 30 * time.Second, PingTimeout: 15 * time.Second,
			WriteByteTimeout: 30 * time.Second},
		// TLS handshake noise from scanners goes to debug level.
		ErrorLog: slog.NewLogLogger(l.Handler(), slog.LevelDebug),
	}
}

func announceSetup(w io.Writer, c config.Config, code, fingerprint string, containerLocked bool) {
	port := "8443"
	if _, p, err := net.SplitHostPort(c.Addr); err == nil && p != "" {
		port = p
	}
	var addrs []string
	host, _, _ := net.SplitHostPort(c.Addr)
	if ip := net.ParseIP(host); host != "" && (ip == nil || !ip.IsUnspecified()) {
		// Listening on one address only.
		addrs = append(addrs, "https://"+net.JoinHostPort(host, port)+"/admin/setup")
	} else {
		addrs = append(addrs, "https://localhost:"+port+"/admin/setup")
	}
	if ifs, err := net.InterfaceAddrs(); err == nil && len(addrs) == 1 && (host == "" || net.ParseIP(host).IsUnspecified()) {
		for _, ia := range ifs {
			if n, ok := ia.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
				addrs = append(addrs, "https://"+n.IP.String()+":"+port+"/admin/setup")
			}
		}
	}
	if c.TLS == config.TLSProxy {
		addrs = []string{"your proxy's address followed by /admin/setup"}
	}
	b := &strings.Builder{}
	fmt.Fprintln(b, "")
	fmt.Fprintln(b, "  ┌───────────────────────────────────────────────────────────────")
	fmt.Fprintln(b, "  │ Saker Sync needs setting up. Open one of these in a browser:")
	for _, s := range addrs {
		fmt.Fprintln(b, "  │   "+s)
	}
	if fingerprint != "" {
		fmt.Fprintln(b, "  │")
		fmt.Fprintln(b, "  │ The browser warns about the certificate, which this server made itself. Before")
		fmt.Fprintln(b, "  │ you continue, view the certificate there and check that its SHA-256 fingerprint is:")
		fmt.Fprintln(b, "  │   "+fingerprint)
		fmt.Fprintln(b, "  │ If it isn't, stop: something is between you and the server.")
	}
	if containerLocked {
		fmt.Fprintln(b, "  │")
		fmt.Fprintln(b, "  │ In a container, the admin pages answer only loopback until you set")
		fmt.Fprintln(b, "  │ SAKER_SYNC_ADMIN_NETWORKS to the network you'll use, for example")
		fmt.Fprintln(b, "  │   -e SAKER_SYNC_ADMIN_NETWORKS=192.168.1.0/24   (then recreate the container)")
	}
	fmt.Fprintln(b, "  │")
	fmt.Fprintln(b, "  │ Setup code: "+code)
	fmt.Fprintln(b, "  │ It works once, and a new one is made each time the server starts.")
	fmt.Fprintln(b, "  └───────────────────────────────────────────────────────────────")
	fmt.Fprintln(b, "")
	io.WriteString(w, b.String())
}

// cachedLocalNetworks expands the "local" admin-network entry from the
// machine's interfaces, re-reading them at most every 30 seconds.
func cachedLocalNetworks() func() []netip.Prefix {
	var mu sync.Mutex
	var at time.Time
	var nets []netip.Prefix
	return func() []netip.Prefix {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) > 30*time.Second {
			nets, at = netutil.LocalNetworks(netutil.SystemInterfaces()), time.Now()
		}
		return nets
	}
}

// PerAddressConnections is how many of n connections one client address (IPv6:
// one /64) may hold, so one client can't take every slot.
func PerAddressConnections(n int) int { return app.PerAddress(n) }

// PerNetworkConnections is how many of n connections one network (IPv6 /48,
// IPv4 /24) may hold, so a few neighbouring addresses can't take every slot.
func PerNetworkConnections(n int) int { return app.PerNetwork(n) }

// newConnGrace is how long a new connection may go without a request before it
// counts as idle, for eviction.
const newConnGrace = 2 * time.Second

// stalledAfter is how long a connection with a request in progress may move no
// bytes before it can be closed for a new client. Event streams send a comment
// more often than this.
const stalledAfter = 45 * time.Second

// LimitListener caps open connections at n. One address (IPv6: one /64) may
// hold at most perAddr and one network (IPv6 /48, IPv4 /24) at most perNet: a
// further connection from them closes their longest-idle one (keep-alive, or
// new without a request), or is itself closed if none is idle. Addresses for
// which exempt is true aren't capped this way. When all n are open, a new
// connection closes the longest-idle one of all, or one whose request has
// stalled (stalledAfter), and otherwise Accept waits. Set the server's
// ConnState to the listener's ConnState, so it knows which connections are idle.
func LimitListener(l net.Listener, n, perAddr, perNet int, exempt func(netip.Addr) bool) net.Listener {
	return &limitListener{Listener: l, sem: make(chan struct{}, n), done: make(chan struct{}),
		perAddr: perAddr, perNet: perNet, exempt: exempt, open: map[string]int{}, conns: map[*limitConn]struct{}{}}
}

type limitListener struct {
	net.Listener
	sem       chan struct{}
	done      chan struct{}
	closeOnce sync.Once
	perAddr   int
	perNet    int
	exempt    func(netip.Addr) bool
	mu        sync.Mutex
	open      map[string]int // connections per address and network key
	conns     map[*limitConn]struct{}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		addrKey, netKey := l.keys(c)
		if addrKey != "" && !l.makeRoom(addrKey, netKey) {
			c.Close()
			continue
		}
		// Wait for a slot, closing idle connections to make one.
		if !l.slot() {
			c.Close()
			return nil, net.ErrClosed
		}
		l.mu.Lock()
		if addrKey != "" && (l.open[addrKey] >= l.perAddr || l.open[netKey] >= l.perNet) {
			l.mu.Unlock()
			c.Close()
			<-l.sem
			continue
		}
		if addrKey != "" {
			l.open[addrKey]++
			l.open[netKey]++
		}
		lc := &limitConn{Conn: c, since: time.Now(), addrKey: addrKey, netKey: netKey}
		lc.moved.Store(time.Now().UnixNano())
		l.conns[lc] = struct{}{}
		l.mu.Unlock()
		lc.release = func() {
			l.mu.Lock()
			delete(l.conns, lc)
			for _, k := range []string{addrKey, netKey} {
				if k != "" {
					if l.open[k]--; l.open[k] <= 0 {
						delete(l.open, k)
					}
				}
			}
			l.mu.Unlock()
			<-l.sem
		}
		return lc, nil
	}
}

// makeRoom reports whether a client may open another connection, closing idle
// ones of its own address or network if they are at their cap.
func (l *limitListener) makeRoom(addrKey, netKey string) bool {
	for {
		l.mu.Lock()
		addrFull, netFull := l.open[addrKey] >= l.perAddr, l.open[netKey] >= l.perNet
		l.mu.Unlock()
		if !addrFull && !netFull {
			return true
		}
		if !l.evict(false, func(c *limitConn) bool {
			return addrFull && c.addrKey == addrKey || !addrFull && c.netKey == netKey
		}) {
			return false
		}
	}
}

// slot takes a connection slot for a client that has arrived. While all are
// taken it closes the longest-idle connection, checking again as connections
// go idle. It returns false if the listener is closed.
func (l *limitListener) slot() bool {
	select {
	case l.sem <- struct{}{}:
		return true
	default:
	}
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		all := func(*limitConn) bool { return true }
		if !l.evict(false, all) {
			l.evict(true, all)
		}
		select {
		case l.sem <- struct{}{}:
			return true
		case <-l.done:
			return false
		case <-tick.C:
		}
	}
}

// ConnState records which connections are idle; use it as http.Server.ConnState.
func (l *limitListener) ConnState(c net.Conn, s http.ConnState) {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	lc, ok := c.(*limitConn)
	if !ok {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	switch s {
	case http.StateActive:
		lc.active, lc.idle = true, false
	case http.StateIdle:
		lc.active, lc.idle, lc.since = false, true, time.Now()
	}
}

// evict closes the matching connection that has been idle longest or, with
// stalled, whose request has moved no bytes for longest (and at least
// stalledAfter). It reports whether there was one.
func (l *limitListener) evict(stalled bool, match func(*limitConn) bool) bool {
	now := time.Now()
	l.mu.Lock()
	var oldest *limitConn
	var oldestAt time.Time
	for c := range l.conns {
		if !match(c) {
			continue
		}
		at := c.since
		if stalled {
			if at = time.Unix(0, c.moved.Load()); now.Sub(at) < stalledAfter {
				continue
			}
		} else if !c.idle && (c.active || now.Sub(c.since) < newConnGrace) {
			continue
		}
		if oldest == nil || at.Before(oldestAt) {
			oldest, oldestAt = c, at
		}
	}
	l.mu.Unlock()
	if oldest == nil {
		return false
	}
	oldest.Close()
	return true
}

// keys are the per-address and per-network keys of a connection, or "" if it
// isn't capped.
func (l *limitListener) keys(c net.Conn) (addr, network string) {
	ta, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok || l.perAddr <= 0 {
		return "", ""
	}
	ip := ta.AddrPort().Addr().Unmap()
	if l.exempt != nil && l.exempt(ip) {
		return "", ""
	}
	if ip.Is4() {
		p, _ := ip.Prefix(24)
		return ip.String(), "net:" + p.String()
	}
	return ratelimit.IPKey(ip), "net:" + ratelimit.NetKey(ip)
}

func (l *limitListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
	addrKey string
	netKey  string
	moved   atomic.Int64 // when bytes last moved, in Unix nanoseconds
	// Guarded by the listener's mu.
	active, idle bool
	since        time.Time // accepted, or idle since
}

func (c *limitConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.moved.Store(time.Now().UnixNano())
	}
	return n, err
}

func (c *limitConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.moved.Store(time.Now().UnixNano())
	}
	return n, err
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
