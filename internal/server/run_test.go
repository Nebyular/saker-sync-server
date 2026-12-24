package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/tlsconf"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestRun starts the real server on a random loopback port with a self-signed
// certificate, checks TLS and the setup announcement, and stops it.
func TestRun(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	logs := &syncBuffer{}
	ready := make(chan net.Addr, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	env := map[string]string{"SAKER_SYNC_ADDR": "127.0.0.1:0"}
	go func() {
		done <- Run(ctx, Options{DataDir: dir, Version: "9.9.9", Log: logs, Getenv: func(k string) string { return env[k] },
			Ready: func(a net.Addr) { ready <- a }})
	}()
	var addr net.Addr
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		t.Fatal("server didn't start")
	}

	// Pin the server's own certificate, as a client would after confirming it.
	pemBytes, err := os.ReadFile(filepath.Join(dir, "tls", "cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemBytes)
	blk, _ := pem.Decode(pemBytes)
	cert, _ := x509.ParseCertificate(blk.Bytes)
	if !strings.Contains(strings.Join(cert.DNSNames, ","), "localhost") {
		t.Fatalf("certificate names: %v", cert.DNSNames)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"}}}
	res, err := client.Get("https://" + addr.String() + "/v1/info")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), `"version":"9.9.9"`) {
		t.Fatalf("info: %d %s", res.StatusCode, body)
	}
	if res.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated %x, want TLS 1.3", res.TLS.Version)
	}

	// TLS 1.1 and old CBC suites are refused.
	for _, tc := range []*tls.Config{
		{MaxVersion: tls.VersionTLS11, InsecureSkipVerify: true},
		{MaxVersion: tls.VersionTLS12, InsecureSkipVerify: true, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}},
	} {
		c, err := tls.Dial("tcp", addr.String(), tc)
		if err == nil {
			c.Close()
			t.Fatalf("handshake with %+v succeeded", tc)
		}
	}
	// TLS 1.2 with an AEAD suite works.
	c, err := tls.Dial("tcp", addr.String(), &tls.Config{MaxVersion: tls.VersionTLS12, RootCAs: pool, ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	// Headers over 16 KiB are refused.
	conn, err := tls.Dial("tcp", addr.String(), &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "GET /v1/info HTTP/1.1\r\nHost: localhost\r\nX-Big: %s\r\n\r\n", strings.Repeat("a", 40<<10))
	line, _ := bufio.NewReader(conn).ReadString('\n')
	conn.Close()
	if !strings.Contains(line, "431") {
		t.Fatalf("big header: %q", line)
	}

	// So was the certificate's fingerprint, and the certificate doesn't name the machine.
	if sum := sha256.Sum256(cert.Raw); !strings.Contains(strings.ReplaceAll(logs.String(), ":", ""), strings.ToUpper(hex.EncodeToString(sum[:]))) {
		t.Fatal("no certificate fingerprint in the setup banner")
	}
	if len(cert.DNSNames) != 1 || len(cert.IPAddresses) != 2 {
		t.Fatalf("certificate names: %v %v", cert.DNSNames, cert.IPAddresses)
	}

	// The setup code was announced, and no secrets were logged.
	out := logs.String()
	if !strings.Contains(out, "Setup code: ") || !strings.Contains(out, "/admin/setup") {
		t.Fatalf("no setup announcement:\n%s", out)
	}
	// The code is in the banner only, not in a structured log attribute.
	if strings.Contains(out, "code=") || strings.Count(out, "Setup code: ") != 1 {
		t.Fatalf("setup code logged more than once:\n%s", out)
	}
	if !strings.Contains(out, `route="GET /v1/info"`) {
		t.Fatalf("no access log:\n%s", out)
	}
	for _, f := range []string{"secret.key", "config.json", "sync.db", "tls/key.pem"} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is readable by others: %v", f, st.Mode())
		}
	}
	// A second server can't use the same folder.
	if err := Run(context.Background(), Options{DataDir: dir, Log: io.Discard, Getenv: func(k string) string { return env[k] }}); err == nil || !strings.Contains(err.Error(), "another Saker Sync server") {
		t.Fatalf("second server: %v", err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("server didn't stop")
	}
}

func TestServerTimeouts(t *testing.T) {
	s := NewHTTPServer(http.NotFoundHandler(), nil, discardLogger())
	if s.ReadHeaderTimeout != 10*time.Second || s.ReadTimeout != 60*time.Second || s.WriteTimeout != 60*time.Second ||
		s.IdleTimeout != 30*time.Second || s.MaxHeaderBytes != 16<<10 {
		t.Fatalf("timeouts: %+v", s)
	}
	if h := s.HTTP2; h == nil || h.MaxConcurrentStreams != 32 || h.PingTimeout == 0 || h.WriteByteTimeout == 0 {
		t.Fatalf("HTTP/2 limits: %+v", h)
	}
}

func TestSelfSignedKeyKept(t *testing.T) {
	dir := t.TempDir()
	_, a, err := tlsconf.SelfSigned(dir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(dir, "tls", "cert.pem")) // renewal
	_, b, err := tlsconf.SelfSigned(dir, "sync.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.SPKISHA256 != b.SPKISHA256 || a.SHA256 == b.SHA256 {
		t.Fatal("renewal changed the key (or not the certificate)")
	}
	p, err := tlsconf.New(config.Config{TLS: config.TLSSelfSigned}, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	tc := p.TLSConfig()
	if tc.MinVersion != tls.VersionTLS12 {
		t.Fatal("min version")
	}
	for _, s := range tc.CipherSuites {
		name := tls.CipherSuiteName(s)
		if !strings.Contains(name, "GCM") && !strings.Contains(name, "CHACHA20") {
			t.Fatalf("non-AEAD suite %s", name)
		}
	}
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newTestLogger(w io.Writer) *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }
