package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSaveAndEnv(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{"SAKER_SYNC_TLS": "proxy", "SAKER_SYNC_ADMIN_NETWORKS": "10.0.0.0/8, 192.168.0.0/16", "SAKER_SYNC_TRUSTED_PROXIES": "172.18.0.2"}
	s, err := Load(dir, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	c := s.Get()
	// Proxy mode with the default address listens on loopback only.
	if c.TLS != TLSProxy || len(c.AdminNetworks) != 2 || c.Addr != "127.0.0.1:8443" || len(c.TrustedProxies) != 1 {
		t.Fatalf("effective: %+v", c)
	}
	if s.File().TLS != TLSSelfSigned || !s.FromEnv("SAKER_SYNC_TLS") {
		t.Fatal("env leaked into the file")
	}
	if err := s.Update(func(c *Config) { c.Registration = RegClosed }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(c *Config) { c.Registration = "open" }); err == nil {
		t.Fatal("open registration accepted")
	}
	if err := s.Update(func(c *Config) { c.AdminNetworks = []string{"nope"} }); err == nil {
		t.Fatal("bad network accepted")
	}
	if err := s.Update(func(c *Config) { c.TLS = TLSACME }); err == nil {
		t.Fatal("ACME without a domain accepted")
	}
	st, err := os.Stat(filepath.Join(dir, "config.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("config.json: %v %v", st, err)
	}
	s2, err := Load(dir, nil)
	if err != nil || s2.Get().Registration != RegClosed || s2.Get().TLS != TLSSelfSigned {
		t.Fatalf("reload: %+v %v", s2.Get(), err)
	}
	if _, err := Load(dir, func(k string) string { return map[string]string{"SAKER_SYNC_TLS": "bogus"}[k] }); err == nil {
		t.Fatal("bad env accepted")
	}
}

func TestValidDomain(t *testing.T) {
	for s, want := range map[string]bool{"sync.example.com": true, "localhost": true, "a": false, "-a.com": false, "a..b": false, "a b.com": false, "x.com.": false} {
		if ValidDomain(s) != want {
			t.Errorf("%q", s)
		}
	}
}

func TestProxyAddressAndTrustedProxies(t *testing.T) {
	env := map[string]string{"SAKER_SYNC_TLS": "proxy", "SAKER_SYNC_ADDR": ":9000"}
	dir := t.TempDir()
	if _, err := Load(dir, func(k string) string { return env[k] }); !errors.Is(err, ErrProxyWithoutTrusted) {
		t.Fatalf("proxy mode without trusted proxies loaded: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"tls":"self-signed","trustedProxies":["10.1.2.3"]}`), 0o600)
	s, err := Load(dir, func(k string) string { return env[k] })
	if err != nil || s.Get().Addr != ":9000" {
		t.Fatalf("an explicit address must be kept: %v %v", s.Get().Addr, err)
	}
	for _, bad := range []string{"203.0.113.5", "10.0.0.0/8", "0.0.0.0/0", "fd00::/32", "2001:db8::1"} {
		if err := s.Update(func(c *Config) { c.TrustedProxies = []string{bad} }); err == nil {
			t.Errorf("trusted proxy %s accepted", bad)
		}
	}
	for _, good := range []string{"127.0.0.1", "172.18.0.0/16", "fd00:1:2::/48"} {
		if err := s.Update(func(c *Config) { c.TrustedProxies = []string{good} }); err != nil {
			t.Errorf("trusted proxy %s refused: %v", good, err)
		}
	}
	if err := s.Update(func(c *Config) { c.TrustedProxies = []string{"203.0.113.5"}; c.TrustedProxiesUnchecked = true }); err != nil {
		t.Errorf("unchecked proxies refused: %v", err)
	}
	// Proxy mode can't lose its last trusted proxy, nor be chosen without one.
	if err := s.Update(func(c *Config) { c.TrustedProxies = nil }); !errors.Is(err, ErrProxyWithoutTrusted) {
		t.Errorf("trusted proxies removed in proxy mode: %v", err)
	}
	f, err := Load(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Update(func(c *Config) { c.TLS = TLSProxy }); !errors.Is(err, ErrProxyWithoutTrusted) {
		t.Errorf("proxy mode chosen without trusted proxies: %v", err)
	}
	if err := f.Update(func(c *Config) { c.TLS, c.TrustedProxies = TLSProxy, []string{"127.0.0.1"} }); err != nil {
		t.Errorf("proxy mode with a trusted proxy refused: %v", err)
	}
	// SAKER_SYNC_TRUSTED_PROXIES counts too.
	pe := map[string]string{"SAKER_SYNC_TLS": "proxy", "SAKER_SYNC_TRUSTED_PROXIES": "127.0.0.1"}
	if _, err := Load(t.TempDir(), func(k string) string { return pe[k] }); err != nil {
		t.Errorf("proxy mode with trusted proxies from the environment: %v", err)
	}
}
