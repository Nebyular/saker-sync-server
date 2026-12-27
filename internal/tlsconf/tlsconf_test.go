package tlsconf

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/config"
)

type fakeConn struct {
	net.Conn
	remote net.Addr
}

func (f fakeConn) RemoteAddr() net.Addr { return f.remote }

// In ACME mode, the self-signed fallback (which names this machine and its
// addresses) goes only to local clients.
func TestACMEFallbackOnlyForLocalPeers(t *testing.T) {
	p, err := New(config.Config{TLS: config.TLSACME, Domain: "sync.example.com"}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	hello := func(remote, sni string) (*tls.Certificate, error) {
		addr, _ := net.ResolveTCPAddr("tcp", remote)
		return p.getCertificate(&tls.ClientHelloInfo{ServerName: sni, Conn: fakeConn{remote: addr}})
	}
	for _, r := range []string{"127.0.0.1:1", "192.168.1.9:1", "[fd00::2]:1"} {
		if c, err := hello(r, ""); err != nil || c != p.self {
			t.Errorf("%s: %v", r, err)
		}
	}
	for _, r := range []string{"203.0.113.9:1", "[2001:db8::1]:1"} {
		if _, err := hello(r, "192.0.2.1"); err == nil {
			t.Errorf("%s got the self-signed certificate", r)
		}
	}
}

// A sign-in proof may name the key the server presents now, or one it stopped
// presenting less than a day ago (a renewed certificate), and no other.
func TestPresents(t *testing.T) {
	var p Provider
	old, renewed := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("old")}, &x509.Certificate{RawSubjectPublicKeyInfo: []byte("new")}
	sum := func(c *x509.Certificate) []byte { s := sha256.Sum256(c.RawSubjectPublicKeyInfo); return s[:] }
	if p.Presents(sum(old)) {
		t.Fatal("a key never presented")
	}
	p.NotePresented("acme", old)
	p.NotePresented("acme", renewed)
	if !p.Presents(sum(old)) || !p.Presents(sum(renewed)) || p.Presents(sum(old)[:31]) || p.Presents(nil) {
		t.Fatal("just renewed")
	}
	for k := range p.keys.last {
		p.keys.last[k] = time.Now().Add(-keyMemory - time.Minute)
	}
	if p.Presents(sum(old)) || !p.Presents(sum(renewed)) {
		t.Fatal("a day later only the current key counts")
	}
}
