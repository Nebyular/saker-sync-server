// Package config loads and saves the server's config.json and applies the
// environment overrides of spec section 10.3.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/Nebyular/saker-sync-server/internal/proof"
)

// TLS modes.
const (
	TLSSelfSigned = "self-signed"
	TLSACME       = "acme"
	TLSFiles      = "files"
	TLSProxy      = "proxy"
)

// Registration modes. The user chose invite-only registration; "closed" stops it.
const (
	RegInvite = "invite"
	RegClosed = "closed"
)

// Limits are announced in GET /v1/info.
type Limits struct {
	RecordBytes  int64 `json:"recordBytes"`
	BatchRecords int   `json:"batchRecords"`
	BatchBytes   int64 `json:"batchBytes"`
	AccountBytes int64 `json:"accountBytes"`
}

// DefaultLimits are the spec's defaults (7.1).
var DefaultLimits = Limits{RecordBytes: 256 << 10, BatchRecords: 500, BatchBytes: 4 << 20, AccountBytes: 1 << 30}

// Config is what config.json holds.
type Config struct {
	Addr     string `json:"addr"`               // listen address, default ":8443"
	HTTPAddr string `json:"httpAddr,omitempty"` // ACME http-01 listener, e.g. ":80"; empty = TLS-ALPN-01 only
	Domain   string `json:"domain,omitempty"`
	TLS      string `json:"tls"`
	CertFile string `json:"certFile,omitempty"`
	KeyFile  string `json:"keyFile,omitempty"`
	ACMEMail string `json:"acmeEmail,omitempty"`

	AdminNetworks  []string `json:"adminNetworks"`            // CIDRs allowed to reach /admin; "local" = loopback and this machine's private subnets
	TrustedProxies []string `json:"trustedProxies,omitempty"` // CIDRs whose X-Forwarded-For is believed
	// TrustedProxiesUnchecked allows public or wide trusted-proxy networks.
	TrustedProxiesUnchecked bool `json:"trustedProxiesUnchecked,omitempty"`

	// Addresses are the https addresses devices use in proxy mode, where the server can't see its own certificate
	// (spec v2, 7.3). Without one it doesn't speak version 2.
	Addresses []string `json:"addresses,omitempty"`

	MinFreeMiB     int `json:"minFreeMiB"`     // writes are refused when the data disk has less free
	MaxConnections int `json:"maxConnections"` // open connections at once

	Registration string `json:"registration"`
	Limits       Limits `json:"limits"`
	LogLevel     string `json:"logLevel"`
	UpdateCheck  bool   `json:"updateCheck"`

	BackupDir      string `json:"backupDir,omitempty"`
	BackupKeep     int    `json:"backupKeep,omitempty"`
	BackupInterval int    `json:"backupIntervalHours,omitempty"`
}

// Local is the admin-network entry meaning loopback plus the private subnets of
// this machine's own network interfaces (not container or VM bridges).
const Local = "local"

// DefaultAdminNetworks is the default allowlist for /admin.
var DefaultAdminNetworks = []string{Local}

// Default returns a new configuration.
func Default() Config {
	return Config{
		Addr:           ":8443",
		TLS:            TLSSelfSigned,
		AdminNetworks:  append([]string(nil), DefaultAdminNetworks...),
		Registration:   RegInvite,
		Limits:         DefaultLimits,
		LogLevel:       "info",
		UpdateCheck:    true,
		BackupKeep:     7,
		MinFreeMiB:     1024,
		MaxConnections: 1024,
	}
}

// Validate checks a configuration.
func (c *Config) Validate() error {
	switch c.TLS {
	case TLSSelfSigned, TLSProxy:
	case TLSACME:
		if c.Domain == "" {
			return errors.New("a domain is needed for Let's Encrypt")
		}
	case TLSFiles:
		if c.CertFile == "" || c.KeyFile == "" {
			return errors.New("certificate and key files are needed")
		}
	default:
		return fmt.Errorf("unknown TLS mode %q", c.TLS)
	}
	if c.Domain != "" && !ValidDomain(c.Domain) {
		return fmt.Errorf("%q isn't a valid domain name", c.Domain)
	}
	if c.Registration != RegInvite && c.Registration != RegClosed {
		return fmt.Errorf("unknown registration mode %q", c.Registration)
	}
	if _, err := ParseNetworks(c.AdminNetworks); err != nil {
		return fmt.Errorf("admin networks: %w", err)
	}
	proxies, err := ParseNetworks(c.TrustedProxies)
	if err != nil {
		return fmt.Errorf("trusted proxies: %w", err)
	}
	if !c.TrustedProxiesUnchecked {
		for _, p := range proxies {
			if err := checkProxyNetwork(p); err != nil {
				return err
			}
		}
	}
	if _, err := ProofHosts(c.Addresses); err != nil {
		return err
	}
	if c.MinFreeMiB < 0 || c.MinFreeMiB > 1<<20 || c.MaxConnections < 16 || c.MaxConnections > 1<<20 {
		return errors.New("minFreeMiB or maxConnections is out of range")
	}
	l := c.Limits
	if l.RecordBytes < 1024 || l.RecordBytes > 16<<20 || l.BatchRecords < 1 || l.BatchRecords > 5000 ||
		l.BatchBytes < l.RecordBytes || l.BatchBytes > 64<<20 || l.AccountBytes < l.RecordBytes || l.AccountBytes > 1<<40 {
		return errors.New("limits are out of range")
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("unknown log level %q", c.LogLevel)
	}
	if c.BackupKeep < 0 || c.BackupKeep > 1000 || c.BackupInterval < 0 || c.BackupInterval > 24*31 {
		return errors.New("backup settings are out of range")
	}
	return nil
}

// ProofHosts returns the host and port of each address, as proofs name them.
// An address may leave out "https://".
func ProofHosts(addresses []string) ([]string, error) {
	var out []string
	for _, a := range addresses {
		full := a
		if !strings.Contains(a, "://") {
			full = "https://" + a
		}
		h, err := proof.Host(full)
		if err != nil {
			return nil, fmt.Errorf("%q isn't an address devices could use, such as https://sync.example.com (write international names in their xn-- form)", a)
		}
		out = append(out, h)
	}
	return out, nil
}

// ValidDomain reports whether s looks like a DNS name (letters, digits, hyphens, dots).
func ValidDomain(s string) bool {
	if len(s) == 0 || len(s) > 253 || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return strings.Contains(s, ".") || s == "localhost"
}

// ErrProxyWithoutTrusted is returned for proxy mode without a trusted proxy.
var ErrProxyWithoutTrusted = errors.New("behind a reverse proxy, at least one trusted proxy address is needed " +
	"(the proxy's own address, for example 127.0.0.1 when it runs on this machine; " +
	"Settings › Trusted proxy addresses or SAKER_SYNC_TRUSTED_PROXIES)")

// validateEffective checks the configuration in use (file plus environment).
// Beyond Validate, proxy mode needs a trusted proxy: without one every client
// would look like the proxy, and only the proxies may connect in that mode.
func (c *Config) validateEffective() error {
	if err := c.Validate(); err != nil {
		return err
	}
	if c.TLS == TLSProxy {
		if p, _ := ParseNetworks(c.TrustedProxies); len(p) == 0 {
			return ErrProxyWithoutTrusted
		}
	}
	return nil
}

// checkProxyNetwork refuses trusted proxies that are public or wider than a
// /16 (IPv6 /48): believing X-Forwarded-For from so many hosts lets them choose
// their own address for the admin check and the rate limits.
func checkProxyNetwork(p netip.Prefix) error {
	a := p.Addr()
	if a.IsGlobalUnicast() && !a.IsPrivate() {
		return fmt.Errorf("trusted proxy %s is a public address; set trustedProxiesUnchecked (SAKER_SYNC_TRUSTED_PROXIES_UNCHECKED=1) if you really mean it", p)
	}
	if (a.Is4() && p.Bits() < 16) || (a.Is6() && p.Bits() < 48) {
		return fmt.Errorf("trusted proxy network %s is wider than /16 (IPv6 /48); list the proxy's own address", p)
	}
	return nil
}

// LocalNetworks expands the "local" admin-network entry. It is replaced by the
// server at start-up with a function that reads the machine's interfaces.
var LocalNetworks = func() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
}

// ParseNetworks parses CIDRs or single addresses; "local" expands to LocalNetworks.
func ParseNetworks(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.EqualFold(s, Local) {
			out = append(out, LocalNetworks()...)
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%q isn't an address or network", s)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

// Store holds the configuration file and the environment overrides.
type Store struct {
	mu       sync.RWMutex
	path     string
	file     Config
	env      map[string]string
	effected Config
}

// EnvNames lists the overriding environment variables (spec 10.3).
var EnvNames = []string{"SAKER_SYNC_ADDR", "SAKER_SYNC_DOMAIN", "SAKER_SYNC_TLS", "SAKER_SYNC_ADMIN_NETWORKS",
	"SAKER_SYNC_HTTP_ADDR", "SAKER_SYNC_TRUSTED_PROXIES", "SAKER_SYNC_CERT_FILE", "SAKER_SYNC_KEY_FILE", "SAKER_SYNC_LOG_LEVEL",
	"SAKER_SYNC_TRUSTED_PROXIES_UNCHECKED", "SAKER_SYNC_MIN_FREE_MIB", "SAKER_SYNC_MAX_CONNECTIONS", "SAKER_SYNC_ADDRESSES"}

// Load reads dataDir/config.json (creating defaults if missing) and applies env.
func Load(dataDir string, getenv func(string) string) (*Store, error) {
	s := &Store{path: filepath.Join(dataDir, "config.json"), env: map[string]string{}}
	s.file = Default()
	b, err := os.ReadFile(s.path)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &s.file); err != nil {
			return nil, fmt.Errorf("config.json: %w", err)
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, err
	}
	if getenv != nil {
		for _, n := range EnvNames {
			if v := strings.TrimSpace(getenv(n)); v != "" {
				s.env[n] = v
			}
		}
	}
	eff := s.apply(s.file)
	if err := eff.validateEffective(); err != nil {
		return nil, err
	}
	s.effected = eff
	return s, nil
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		out = append(out, p)
	}
	return out
}

func (s *Store) apply(c Config) Config {
	c.AdminNetworks = append([]string(nil), c.AdminNetworks...)
	c.TrustedProxies = append([]string(nil), c.TrustedProxies...)
	c.Addresses = append([]string(nil), c.Addresses...)
	for n, v := range s.env {
		switch n {
		case "SAKER_SYNC_ADDR":
			c.Addr = v
		case "SAKER_SYNC_DOMAIN":
			c.Domain = v
		case "SAKER_SYNC_TLS":
			c.TLS = v
		case "SAKER_SYNC_ADMIN_NETWORKS":
			c.AdminNetworks = splitList(v)
		case "SAKER_SYNC_HTTP_ADDR":
			c.HTTPAddr = v
		case "SAKER_SYNC_TRUSTED_PROXIES":
			c.TrustedProxies = splitList(v)
		case "SAKER_SYNC_ADDRESSES":
			c.Addresses = splitList(v)
		case "SAKER_SYNC_CERT_FILE":
			c.CertFile = v
		case "SAKER_SYNC_KEY_FILE":
			c.KeyFile = v
		case "SAKER_SYNC_LOG_LEVEL":
			c.LogLevel = v
		case "SAKER_SYNC_TRUSTED_PROXIES_UNCHECKED":
			c.TrustedProxiesUnchecked = v == "1" || strings.EqualFold(v, "true")
		case "SAKER_SYNC_MIN_FREE_MIB":
			c.MinFreeMiB, _ = strconv.Atoi(v)
		case "SAKER_SYNC_MAX_CONNECTIONS":
			c.MaxConnections, _ = strconv.Atoi(v)
		}
	}
	// Behind a proxy, a listen address without a host (the default ":8443")
	// means loopback: plain HTTP must not be open to the network by default.
	// "0.0.0.0:8443", or any address from SAKER_SYNC_ADDR, is used as given.
	if c.TLS == TLSProxy {
		if _, ok := s.env["SAKER_SYNC_ADDR"]; !ok {
			if host, port, err := net.SplitHostPort(c.Addr); err == nil && host == "" {
				c.Addr = net.JoinHostPort("127.0.0.1", port)
			}
		}
	}
	return c
}

// Get returns the effective configuration (file plus environment).
func (s *Store) Get() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := s.effected
	c.AdminNetworks = append([]string(nil), c.AdminNetworks...)
	c.TrustedProxies = append([]string(nil), c.TrustedProxies...)
	c.Addresses = append([]string(nil), c.Addresses...)
	return c
}

// File returns the configuration as stored in config.json.
func (s *Store) File() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.file
}

// FromEnv reports whether the variable overrides the file.
func (s *Store) FromEnv(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.env[name]
	return ok
}

// Update changes the file configuration with f, validates the result and writes it.
func (s *Store) Update(f func(c *Config)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.file
	c.AdminNetworks = append([]string(nil), c.AdminNetworks...)
	c.TrustedProxies = append([]string(nil), c.TrustedProxies...)
	c.Addresses = append([]string(nil), c.Addresses...)
	f(&c)
	if err := c.Validate(); err != nil {
		return err
	}
	eff := s.apply(c)
	if err := eff.validateEffective(); err != nil {
		return err
	}
	if s.path != "" {
		b, _ := json.MarshalIndent(c, "", "  ")
		tmp := s.path + ".tmp"
		if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, s.path); err != nil {
			return err
		}
	}
	s.file, s.effected = c, eff
	return nil
}

// Save writes the current file configuration (used on first start).
func (s *Store) Save() error { return s.Update(func(*Config) {}) }

// NewMemory returns a store that doesn't touch the disk, for tests.
func NewMemory(c Config) *Store {
	return &Store{file: c, effected: c, env: map[string]string{}}
}
