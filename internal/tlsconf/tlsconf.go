// Package tlsconf provides the server's certificates: self-signed (the key is
// kept across renewals so clients' SPKI pins survive), Let's Encrypt through
// ACME, certificate files, or none behind a reverse proxy.
package tlsconf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/Nebyular/saker-sync-server/internal/config"
)

// CertInfo describes the certificate in use.
type CertInfo struct {
	Mode        string
	Subject     string
	Names       []string
	NotAfter    time.Time
	SHA256      string // of the certificate, colon-separated hex
	SPKISHA256  string // of the SubjectPublicKeyInfo, hex; what clients pin
	SelfSigned  bool
	Unavailable string // why there's no certificate yet (ACME before the first one)
}

// Provider supplies certificates for the configured mode.
type Provider struct {
	mode     string
	self     *tls.Certificate
	selfInfo CertInfo
	acme     *autocert.Manager
	domain   string

	keys keyLog

	mu       sync.Mutex
	files    *tls.Certificate
	filesMod time.Time
	checked  time.Time
	certFile string
	keyFile  string
}

// New prepares certificates. For proxy mode it returns a provider with no TLS.
func New(c config.Config, dataDir string, log *slog.Logger) (*Provider, error) {
	p := &Provider{mode: c.TLS, domain: strings.ToLower(c.Domain)}
	if c.TLS == config.TLSProxy {
		return p, nil
	}
	// A self-signed certificate is always prepared: it is the certificate in
	// self-signed mode and the fallback for addresses an ACME certificate doesn't cover.
	cert, info, err := SelfSigned(dataDir, c.Domain, log)
	if err != nil {
		return nil, err
	}
	p.self, p.selfInfo = cert, info
	switch c.TLS {
	case config.TLSACME:
		dir := filepath.Join(dataDir, "acme")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		p.acme = &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(p.domain),
			Cache:      autocert.DirCache(dir),
			Email:      c.ACMEMail,
		}
	case config.TLSFiles:
		p.certFile, p.keyFile = c.CertFile, c.KeyFile
		if _, err := p.loadFiles(true); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Mode returns the TLS mode.
func (p *Provider) Mode() string { return p.mode }

// TLSConfig returns the server TLS configuration, or nil in proxy mode.
func (p *Provider) TLSConfig() *tls.Config {
	if p.mode == config.TLSProxy {
		return nil
	}
	tc := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// TLS 1.3 suites aren't configurable and are all AEAD. For 1.2, only
		// ECDHE with AES-GCM or ChaCha20-Poly1305.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: p.getCertificate,
	}
	if p.acme != nil {
		tc.NextProtos = append(tc.NextProtos, acme.ALPNProto)
	}
	return tc
}

// keyLog notes the public keys the server presents.
type keyLog struct {
	mu   sync.Mutex
	now  map[string][32]byte    // by kind of certificate: the key presented last
	last map[[32]byte]time.Time // when each was presented last
}

// keyMemory is how long a replaced key still counts as the server's: a client
// may have connected under the old certificate, and can resume that session,
// certificate included, for up to 7 days.
const keyMemory = 8 * 24 * time.Hour

// NotePresented records a certificate's key; kind is where the certificate comes from.
func (p *Provider) NotePresented(kind string, c *x509.Certificate) {
	sum, now := sha256.Sum256(c.RawSubjectPublicKeyInfo), time.Now()
	k := &p.keys
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.now == nil {
		k.now, k.last = map[string][32]byte{}, map[[32]byte]time.Time{}
	}
	if old, ok := k.now[kind]; ok && old != sum {
		k.last[old] = now // presented until now
	}
	k.now[kind], k.last[sum] = sum, now
	for s, t := range k.last {
		if now.Sub(t) > keyMemory {
			delete(k.last, s)
		}
	}
}

// Presents reports whether spki, a SHA-256, is a key the server presents, or
// presented in the last 8 days.
func (p *Provider) Presents(spki []byte) bool {
	if len(spki) != 32 {
		return false
	}
	sum, k := [32]byte(spki), &p.keys
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, s := range k.now {
		if s == sum {
			return true
		}
	}
	t, ok := k.last[sum]
	return ok && time.Since(t) <= keyMemory
}

func (p *Provider) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c, err := p.certificate(hello)
	if err != nil || slices.Contains(hello.SupportedProtos, acme.ALPNProto) {
		return c, err // not an ACME challenge's certificate
	}
	leaf := c.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return nil, err
		}
	}
	kind := p.mode
	if c == p.self {
		kind = config.TLSSelfSigned
	}
	p.NotePresented(kind, leaf)
	return c, nil
}

func (p *Provider) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	switch p.mode {
	case config.TLSACME:
		name := strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")
		if name == p.domain {
			return p.acme.GetCertificate(hello)
		}
		// Addresses other than the domain (LAN IPs, localhost) get the self-signed
		// one, but only for local clients: internet scanners needn't learn that
		// there's a server here.
		if hello.Conn != nil && !localPeer(hello.Conn.RemoteAddr()) {
			return nil, errors.New("no certificate for this name")
		}
		return p.self, nil
	case config.TLSFiles:
		return p.loadFiles(false)
	default:
		return p.self, nil
	}
}

// challengeToken is what an ACME http-01 token looks like (RFC 8555, 8.3).
var challengeToken = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// HTTPHandler returns the ACME http-01 handler (which redirects everything else
// to HTTPS), or nil when plain HTTP isn't needed.
func (p *Provider) HTTPHandler() http.Handler {
	if p.acme == nil {
		return nil
	}
	h := p.acme.HTTPHandler(nil)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// autocert answers an odd token with the file system's error, path included.
		if t, ok := strings.CutPrefix(r.URL.Path, "/.well-known/acme-challenge/"); ok && !challengeToken.MatchString(t) {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (p *Provider) loadFiles(force bool) (*tls.Certificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !force && p.files != nil && time.Since(p.checked) < time.Minute {
		return p.files, nil
	}
	p.checked = time.Now()
	st, err := os.Stat(p.certFile)
	if err != nil {
		if p.files != nil {
			return p.files, nil
		}
		return nil, err
	}
	if p.files != nil && st.ModTime().Equal(p.filesMod) {
		return p.files, nil
	}
	c, err := tls.LoadX509KeyPair(p.certFile, p.keyFile)
	if err != nil {
		if p.files != nil {
			return p.files, nil // keep serving the old one while files are being replaced
		}
		return nil, err
	}
	p.files, p.filesMod = &c, st.ModTime()
	return p.files, nil
}

// Info describes the certificate clients see on the main address.
func (p *Provider) Info() CertInfo {
	switch p.mode {
	case config.TLSProxy:
		return CertInfo{Mode: p.mode, Unavailable: "Your reverse proxy provides the certificate."}
	case config.TLSFiles:
		c, err := p.loadFiles(false)
		if err != nil {
			return CertInfo{Mode: p.mode, Unavailable: err.Error()}
		}
		i := describe(c.Leaf)
		i.Mode = p.mode
		return i
	case config.TLSACME:
		c, err := p.acme.GetCertificate(&tls.ClientHelloInfo{ServerName: p.domain, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}})
		if err != nil || c.Leaf == nil {
			msg := "Not issued yet. Saker Sync asks Let's Encrypt when the domain is first visited."
			if err != nil {
				msg += " Last error: " + err.Error()
			}
			return CertInfo{Mode: p.mode, Unavailable: msg}
		}
		i := describe(c.Leaf)
		i.Mode = p.mode
		return i
	}
	return p.selfInfo
}

// SelfInfo describes the self-signed certificate (also served for LAN addresses in ACME mode).
func (p *Provider) SelfInfo() CertInfo { return p.selfInfo }

func describe(c *x509.Certificate) CertInfo {
	if c == nil {
		return CertInfo{}
	}
	sum := sha256.Sum256(c.Raw)
	spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	names := append([]string(nil), c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	return CertInfo{
		Subject: c.Subject.CommonName, Names: names, NotAfter: c.NotAfter,
		SHA256: colonHex(sum[:]), SPKISHA256: hex.EncodeToString(spki[:]),
		SelfSigned: c.Issuer.String() == c.Subject.String(),
	}
}

func colonHex(b []byte) string {
	s := strings.ToUpper(hex.EncodeToString(b))
	var out strings.Builder
	for i := 0; i < len(s); i += 2 {
		if i > 0 {
			out.WriteByte(':')
		}
		out.WriteString(s[i : i+2])
	}
	return out.String()
}

// localNames returns the names and addresses a self-signed certificate covers.
// They don't include the machine's own name or addresses, since everyone who
// can connect sees the certificate; clients check its key, not its names.
func localNames(domain string) ([]string, []net.IP) {
	dns := []string{"localhost"}
	if domain != "" {
		dns = append(dns, strings.ToLower(domain))
	}
	slices.Sort(dns)
	return slices.Compact(dns), []net.IP{net.IPv4(127, 0, 0, 1).To4(), net.IPv6loopback}
}

// SelfSigned loads or creates dataDir/tls/key.pem and cert.pem. The key is kept;
// the certificate is renewed 30 days before it expires or when the domain changes.
func SelfSigned(dataDir, domain string, log *slog.Logger) (*tls.Certificate, CertInfo, error) {
	dir := filepath.Join(dataDir, "tls")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, CertInfo{}, err
	}
	keyPath, certPath := filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem")
	key, err := loadOrCreateKey(keyPath)
	if err != nil {
		return nil, CertInfo{}, err
	}
	dns, ips := localNames(domain)
	if b, err := os.ReadFile(certPath); err == nil {
		if blk, _ := pem.Decode(b); blk != nil {
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil && certStillGood(c, key, dns, ips) {
				return &tls.Certificate{Certificate: [][]byte{c.Raw}, PrivateKey: key, Leaf: c}, selfInfo(c), nil
			}
		}
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Saker Sync Server", Organization: []string{"Saker Sync (self-signed)"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(2 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dns,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, CertInfo{}, err
	}
	if err := writeFileAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, CertInfo{}, err
	}
	c, _ := x509.ParseCertificate(der)
	if log != nil {
		log.Info("created a self-signed certificate", "names", strings.Join(dns, ","), "expires", c.NotAfter.Format(time.DateOnly))
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: c}, selfInfo(c), nil
}

func selfInfo(c *x509.Certificate) CertInfo {
	i := describe(c)
	i.Mode = config.TLSSelfSigned
	i.SelfSigned = true
	return i
}

func certStillGood(c *x509.Certificate, key *ecdsa.PrivateKey, dns []string, ips []net.IP) bool {
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) || time.Until(c.NotAfter) < 30*24*time.Hour {
		return false
	}
	have := slices.Clone(c.DNSNames)
	slices.Sort(have)
	if !slices.Equal(have, dns) {
		return false
	}
	return slices.EqualFunc(c.IPAddresses, ips, net.IP.Equal)
}

func loadOrCreateKey(path string) (*ecdsa.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("%s: not PEM", path)
		}
		k, err := x509.ParseECPrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return k, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// localPeer reports whether a connection comes from loopback or a private network.
func localPeer(a net.Addr) bool {
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}
