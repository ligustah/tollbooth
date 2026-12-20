package gate

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ClientIP extracts the client address from r. With header empty it uses the
// TCP peer. For X-Forwarded-For it takes the rightmost entry, the one added by
// the trusted proxy. It falls back to the peer when the header is missing or
// unparsable.
func ClientIP(r *http.Request, header string) netip.Addr {
	if header != "" {
		v := r.Header.Get(header)
		if strings.EqualFold(header, "X-Forwarded-For") {
			if i := strings.LastIndexByte(v, ','); i >= 0 {
				v = v[i+1:]
			}
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
			return a.Unmap().WithZone("")
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, _ := netip.ParseAddr(host)
	return a.Unmap().WithZone("")
}

// ipKey is what tokens are bound to: the full IPv4 address, or the IPv6
// address truncated to v6Bits, since IPv6 hosts rotate within their prefix.
func ipKey(a netip.Addr, v6Bits int) string {
	if !a.IsValid() {
		return "invalid"
	}
	bits := a.BitLen()
	if a.Is6() {
		bits = v6Bits
	}
	p, _ := a.Prefix(bits)
	return p.String()
}
