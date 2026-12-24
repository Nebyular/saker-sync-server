// Package netutil works out a request's client address, believing forwarded
// headers only from configured proxies, and checks address allowlists.
package netutil

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Contains reports whether a is in any of the networks.
func Contains(nets []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// PeerAddr is the TCP peer's address.
func PeerAddr(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

// ClientAddr returns the client's address. If the peer is a trusted proxy, it
// walks X-Forwarded-For from the right, skipping trusted proxies, and returns
// the first untrusted address. Forwarded headers from anyone else are ignored.
// ok is false if the peer is trusted but the header is missing or malformed.
func ClientAddr(r *http.Request, trusted []netip.Prefix) (addr netip.Addr, ok bool) {
	peer := PeerAddr(r)
	if !peer.IsValid() {
		return peer, false
	}
	if len(trusted) == 0 || !Contains(trusted, peer) {
		return peer, true
	}
	var hops []string
	for _, h := range r.Header.Values("X-Forwarded-For") {
		for _, p := range strings.Split(h, ",") {
			hops = append(hops, strings.TrimSpace(p))
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(hops[i])
		if err != nil {
			return netip.Addr{}, false
		}
		a = a.Unmap()
		if !Contains(trusted, a) {
			return a, true
		}
	}
	// A trusted proxy that forwards no client address: the client is unknown.
	// (A proxy that appends instead of replacing still works: the right-most
	// untrusted hop is the one it saw.)
	if len(hops) == 0 {
		return netip.Addr{}, false
	}
	// Every hop is a trusted proxy: the request came from the proxies themselves.
	a, _ := netip.ParseAddr(hops[0])
	return a.Unmap(), true
}

// HasForwardHeaders reports whether a request carries proxy headers, even empty ones.
func HasForwardHeaders(r *http.Request) bool {
	for _, h := range []string{"X-Forwarded-For", "Forwarded", "X-Real-Ip", "X-Forwarded-Host", "X-Client-Ip", "True-Client-Ip", "Cf-Connecting-Ip",
		"X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Server", "Via"} {
		if len(r.Header.Values(h)) > 0 {
			return true
		}
	}
	return false
}

// IsPublic reports whether an address is a public unicast address.
func IsPublic(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// bridgeLike are interface name prefixes of container and VM bridges, whose
// subnets hold rewritten or untrusted addresses rather than this machine's LAN.
var bridgeLike = []string{"docker", "br-", "veth", "cni", "podman", "virbr", "lxc", "lxd", "flannel", "cali",
	"vmnet", "vboxnet", "kube", "weave", "tun", "tap", "utun", "zt", "vEthernet",
	"incusbr", "nerdctl", "bridge1", "VMware Network Adapter", "VirtualBox Host-Only"}

// Iface is an interface name with its address prefixes.
type Iface struct {
	Name     string
	Prefixes []netip.Prefix
}

// LocalNetworks returns loopback plus the private (RFC 1918, ULA, link-local)
// subnets of the given interfaces, skipping container and VM bridges. Public
// subnets are never included: on a hosted server that would admit neighbours.
func LocalNetworks(ifaces []Iface) []netip.Prefix {
	out := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	for _, in := range ifaces {
		skip := false
		for _, b := range bridgeLike {
			if strings.HasPrefix(strings.ToLower(in.Name), strings.ToLower(b)) {
				skip = true
			}
		}
		if skip {
			continue
		}
		for _, p := range in.Prefixes {
			a := p.Addr().Unmap()
			if a.IsLoopback() || !(a.IsPrivate() || a.IsLinkLocalUnicast()) {
				continue
			}
			out = append(out, netip.PrefixFrom(a, p.Bits()).Masked())
		}
	}
	return out
}

// SystemInterfaces lists the machine's up interfaces and their prefixes.
func SystemInterfaces() []Iface {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []Iface
	for _, in := range ifs {
		if in.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := in.Addrs()
		it := Iface{Name: in.Name}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				ip, ok := netip.AddrFromSlice(n.IP)
				if !ok {
					continue
				}
				bits, _ := n.Mask.Size()
				ip = ip.Unmap()
				if ip.Is4() && bits > 32 {
					bits -= 96
				}
				it.Prefixes = append(it.Prefixes, netip.PrefixFrom(ip, bits))
			}
		}
		out = append(out, it)
	}
	return out
}

// PeerFilter wraps a listener so that it hands on only connections whose peer
// is allowed (asked per connection, so it follows configuration changes);
// others are closed at once, before any TLS or HTTP is read. In proxy mode
// this keeps plain HTTP away from everyone but the trusted proxies.
func PeerFilter(l net.Listener, allow func(netip.Addr) bool) net.Listener {
	return &peerFilter{Listener: l, allow: allow}
}

type peerFilter struct {
	net.Listener
	allow func(netip.Addr) bool
}

func (l *peerFilter) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil && l.allow(ap.Addr().Unmap()) {
			return c, nil
		}
		c.Close()
	}
}
