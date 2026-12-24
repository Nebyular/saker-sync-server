package main

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/server"
)

// The health check works in every mode, also when loopback is a trusted proxy
// (whose requests must carry X-Forwarded-For).
func TestHealthcheck(t *testing.T) {
	for _, tc := range []struct{ tls, proxies string }{
		{"self-signed", ""},
		{"self-signed", "127.0.0.1"},
		{"proxy", "127.0.0.1"},
		{"proxy", "10.255.255.254"},
	} {
		t.Run(tc.tls+"/"+tc.proxies, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := l.Addr().(*net.TCPAddr).Port
			l.Close()
			env := map[string]string{"SAKER_SYNC_ADDR": "127.0.0.1:" + strconv.Itoa(port), "SAKER_SYNC_TLS": tc.tls,
				"SAKER_SYNC_TRUSTED_PROXIES": tc.proxies}
			for k, v := range env {
				t.Setenv(k, v)
			}
			dir := filepath.Join(t.TempDir(), "data")
			ready := make(chan net.Addr, 1)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				done <- server.Run(ctx, server.Options{DataDir: dir, Version: "test", Log: io.Discard,
					Getenv: func(k string) string { return env[k] }, Ready: func(a net.Addr) { ready <- a }})
			}()
			defer func() {
				cancel()
				<-done
			}()
			select {
			case <-ready:
			case err := <-done:
				t.Fatal(err)
			case <-time.After(10 * time.Second):
				t.Fatal("server didn't start")
			}
			if err := healthcheck([]string{"--data", dir}); err != nil {
				t.Errorf("healthcheck: %v", err)
			}
		})
	}
}
