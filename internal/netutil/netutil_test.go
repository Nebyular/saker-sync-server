package netutil

import (
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestClientAddr(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	cases := []struct{ remote, xff, want string }{
		{"203.0.113.1:1", "", "203.0.113.1"},
		{"203.0.113.1:1", "192.168.0.9", "203.0.113.1"}, // untrusted peer: header ignored
		{"10.0.0.2:1", "198.51.100.7", "198.51.100.7"},
		{"10.0.0.2:1", "1.1.1.1, 198.51.100.7, 10.0.0.3", "198.51.100.7"},
		{"[::ffff:10.0.0.2]:1", "198.51.100.7", "198.51.100.7"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		got, ok := ClientAddr(r, trusted)
		if !ok || got.String() != c.want {
			t.Errorf("%s %q: got %v %v", c.remote, c.xff, got, ok)
		}
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.2:1"
	if _, ok := ClientAddr(r, trusted); ok {
		t.Error("trusted proxy without X-Forwarded-For accepted")
	}
	r.Header.Set("X-Forwarded-For", "nonsense")
	if _, ok := ClientAddr(r, trusted); ok {
		t.Error("malformed header accepted")
	}
}

func TestIsPublic(t *testing.T) {
	for s, want := range map[string]bool{"8.8.8.8": true, "192.168.1.1": false, "127.0.0.1": false, "100.64.0.1": false,
		"2001:4860::1": true, "fd00::1": false, "fe80::1": false} {
		if IsPublic(netip.MustParseAddr(s)) != want {
			t.Errorf("%s", s)
		}
	}
}

func TestLocalNetworks(t *testing.T) {
	p := netip.MustParsePrefix
	got := LocalNetworks([]Iface{
		{"en0", []netip.Prefix{p("192.168.1.20/24"), p("fe80::1/64"), p("2001:db8::5/64")}},
		{"eth1", []netip.Prefix{p("203.0.113.7/24")}},
		{"docker0", []netip.Prefix{p("172.17.0.1/16")}},
		{"br-1234", []netip.Prefix{p("172.18.0.1/16")}},
		{"veth9", []netip.Prefix{p("10.9.0.1/24")}},
		{"lo0", []netip.Prefix{p("127.0.0.1/8")}},
	})
	want := map[string]bool{"127.0.0.0/8": true, "::1/128": true, "192.168.1.0/24": true, "fe80::/64": true}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for _, g := range got {
		if !want[g.String()] {
			t.Fatalf("unexpected %s in %v", g, got)
		}
	}
}

func TestPeerFilter(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	allow := make(chan bool, 2)
	allow <- false
	allow <- true
	f := PeerFilter(ln, func(a netip.Addr) bool { return a.IsLoopback() && <-allow })
	defer f.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := f.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	// The first connection is refused: closed by the server, never handed on.
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c1.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c1.Read(make([]byte, 1)); err == nil {
		t.Error("refused connection readable")
	}
	c1.Close()
	c2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("allowed connection not accepted")
	}
}
