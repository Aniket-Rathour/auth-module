package httpauth

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ParseTrustedProxies turns addresses and CIDR ranges ("10.0.0.0/8", "203.0.113.7", "::1")
// into prefixes for ClientIP.
func ParseTrustedProxies(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("httpauth: %q is not an IP address or CIDR range", s)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

// ClientIP returns a function that finds the address of the real client. Rate limits, audit
// events and sessions all record it, so it must not be something the client can choose.
//
// With no trusted proxies it is the connection's address, and X-Forwarded-For is ignored. If
// the connection comes from one of the trusted proxies, the X-Forwarded-For list is read from
// the right: proxies you trust are skipped and the first address that is not one of them is
// the client. Anything to the left of that is whatever the client claimed, and is never used.
// Unparseable entries are ignored.
func ClientIP(trusted []netip.Prefix) func(*http.Request) string {
	isTrusted := func(a netip.Addr) bool {
		for _, p := range trusted {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	return func(r *http.Request) string {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		remote, err := netip.ParseAddr(host)
		if err != nil {
			return host
		}
		remote = remote.Unmap()
		if !isTrusted(remote) {
			return remote.String()
		}
		parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		for i := len(parts) - 1; i >= 0; i-- {
			a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
			if err != nil {
				continue
			}
			if a = a.Unmap(); !isTrusted(a) {
				return a.String()
			}
		}
		return remote.String()
	}
}
