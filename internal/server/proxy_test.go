package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/config"
)

// proxyRequest sends one request straight to the handler from remote.
func proxyRequest(t *testing.T, e *env, method, path, remote string, hdr ...string) int {
	t.Helper()
	h, _ := Handler(e.app, e.hub)
	req := httptest.NewRequest(method, "https://sync.example"+path, nil)
	req.RemoteAddr = remote
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w.Code
}

// Behind a reverse proxy only the trusted proxies are answered, and they must
// say who the client is.
func TestProxyModeGate(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.TLS = config.TLSProxy
		c.TrustedProxies = []string{"172.18.0.2"}
		c.AdminNetworks = []string{"127.0.0.0/8", "192.168.0.0/16"}
	})
	cases := []struct {
		method, path, remote string
		hdr                  []string
		want                 int
	}{
		// Anyone but the proxy is refused, whatever headers they send.
		{"GET", "/v1/info", "203.0.113.9:5000", nil, 403},
		{"GET", "/v1/info", "192.168.1.20:5000", []string{"X-Forwarded-For", "192.168.1.20"}, 403},
		{"GET", "/admin/login", "192.168.1.20:5000", nil, 403},
		// Loopback (not a trusted proxy here) may read /v1/info only, for the health check.
		{"GET", "/v1/info", "127.0.0.1:5000", nil, 200},
		{"HEAD", "/v1/info", "[::1]:5000", nil, 200},
		{"GET", "/admin/login", "127.0.0.1:5000", nil, 403},
		{"POST", "/v1/sessions", "127.0.0.1:5000", nil, 403},
		// The proxy without a usable X-Forwarded-For: refused, never counted as the proxy or "unknown".
		{"GET", "/v1/info", "172.18.0.2:4000", nil, 400},
		{"GET", "/v1/info", "172.18.0.2:4000", []string{"X-Forwarded-For", "garbage"}, 400},
		{"GET", "/admin/login", "172.18.0.2:4000", nil, 400},
		{"GET", "/v1/info", "172.18.0.2:4000", []string{"Forwarded", "for=192.168.1.30"}, 400},
		// The proxy with one: served, and the admin check uses the client's address
		// (303 is the admin app's redirect to setup: allowed in).
		{"GET", "/v1/info", "172.18.0.2:4000", []string{"X-Forwarded-For", "203.0.113.9"}, 200},
		{"GET", "/admin/login", "172.18.0.2:4000", []string{"X-Forwarded-For", "192.168.1.30"}, 303},
		{"GET", "/admin/login", "172.18.0.2:4000", []string{"X-Forwarded-For", "203.0.113.9"}, 403},
		{"GET", "/admin/login", "172.18.0.2:4000", []string{"X-Forwarded-For", "127.0.0.1"}, 303},
	}
	for _, c := range cases {
		if got := proxyRequest(t, e, c.method, c.path, c.remote, c.hdr...); got != c.want {
			t.Errorf("%s %s from %s %v: %d, want %d", c.method, c.path, c.remote, c.hdr, got, c.want)
		}
	}
}

// Outside proxy mode nothing changes for direct clients, and a trusted proxy
// still has to send X-Forwarded-For.
func TestGateOtherModes(t *testing.T) {
	e := newEnv(t)
	if got := proxyRequest(t, e, "GET", "/v1/info", "203.0.113.9:5000", "X-Forwarded-For", "1.2.3.4"); got != 200 {
		t.Errorf("direct client: %d", got)
	}
	e.app.Config.Update(func(c *config.Config) { c.TrustedProxies = []string{"10.0.0.2"} })
	if got := proxyRequest(t, e, "GET", "/v1/info", "10.0.0.2:5000"); got != 400 {
		t.Errorf("trusted proxy without X-Forwarded-For: %d", got)
	}
	if got := proxyRequest(t, e, "GET", "/v1/info", "10.0.0.2:5000", "X-Forwarded-For", "198.51.100.4"); got != 200 {
		t.Errorf("trusted proxy with X-Forwarded-For: %d", got)
	}
	if got := proxyRequest(t, e, "GET", "/v1/info", "203.0.113.9:5000"); got != 200 {
		t.Errorf("direct client with a trusted proxy configured: %d", got)
	}
}

// The real server in proxy mode: refuses to start without a trusted proxy,
// drops connections from other addresses, and answers loopback's health check.
func TestRunProxyMode(t *testing.T) {
	env := map[string]string{"SAKER_SYNC_ADDR": "0.0.0.0:0", "SAKER_SYNC_TLS": "proxy"}
	getenv := func(k string) string { return env[k] }
	err := Run(context.Background(), Options{DataDir: filepath.Join(t.TempDir(), "data"), Log: io.Discard, Getenv: getenv})
	if !errors.Is(err, config.ErrProxyWithoutTrusted) {
		t.Fatalf("proxy mode without trusted proxies: %v", err)
	}

	env["SAKER_SYNC_TRUSTED_PROXIES"] = "10.255.255.254"
	ready := make(chan net.Addr, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{DataDir: filepath.Join(t.TempDir(), "data"), Version: "9.9.9", Log: io.Discard, Getenv: getenv,
			Ready: func(a net.Addr) { ready <- a }})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	var port string
	select {
	case a := <-ready:
		_, port, _ = net.SplitHostPort(a.String())
	case err := <-done:
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		t.Fatal("server didn't start")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	get := func(host, path string) (int, error) {
		res, err := client.Get("http://" + net.JoinHostPort(host, port) + path)
		if err != nil {
			return 0, err
		}
		res.Body.Close()
		return res.StatusCode, nil
	}
	if code, err := get("127.0.0.1", "/v1/info"); err != nil || code != 200 {
		t.Errorf("health check over loopback: %d %v", code, err)
	}
	if code, err := get("127.0.0.1", "/admin/login"); err != nil || code != 403 {
		t.Errorf("admin over loopback: %d %v", code, err)
	}
	// From one of this machine's own non-loopback addresses: not a trusted
	// proxy, so the connection is closed before anything is read.
	var lan string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			lan = n.IP.String()
			break
		}
	}
	if lan == "" {
		t.Log("no non-loopback IPv4 address; skipping the untrusted-peer connection check")
		return
	}
	if code, err := get(lan, "/v1/info"); err == nil {
		t.Errorf("untrusted peer %s got an answer: %d", lan, code)
	}
}
