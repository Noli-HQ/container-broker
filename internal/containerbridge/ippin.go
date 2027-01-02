package containerbridge

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

var ErrBlockedIP = errors.New("destination IP address is blocked by container egress policy")

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this" network
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC1918
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT / Tailscale
	netip.MustParsePrefix("127.0.0.0/8"),    // IPv4 loopback
	netip.MustParsePrefix("169.254.0.0/16"), // IPv4 link-local / cloud metadata
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC1918
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("192.168.0.0/16"), // RFC1918
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("224.0.0.0/4"),    // IPv4 multicast
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved + broadcast
	netip.MustParsePrefix("::/128"),         // IPv6 unspecified
	netip.MustParsePrefix("::1/128"),        // IPv6 loopback
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 well-known prefix (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64 local-use prefix (RFC 8215)
	netip.MustParsePrefix("100::/64"),       // discard-only
	netip.MustParsePrefix("fc00::/7"),       // IPv6 ULA
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
	netip.MustParsePrefix("ff00::/8"),       // IPv6 multicast
}

// privateAllowedBlockedPrefixes blocks unspecified, loopback, link-local/cloud metadata,
// NAT64, multicast, and reserved ranges while permitting RFC1918, CGNAT/Tailscale (100.64.0.0/10),
// and IPv6 ULA (fc00::/7) for explicitly authorized self-hosted Git forges.
var privateAllowedBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // "this" network
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata
	netip.MustParsePrefix("127.0.0.0/8"),        // IPv4 loopback
	netip.MustParsePrefix("169.254.0.0/16"),     // IPv4 link-local / cloud metadata
	netip.MustParsePrefix("192.0.0.0/24"),       // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),      // benchmarking
	netip.MustParsePrefix("224.0.0.0/4"),        // IPv4 multicast
	netip.MustParsePrefix("240.0.0.0/4"),        // reserved + broadcast
	netip.MustParsePrefix("::/128"),             // IPv6 unspecified
	netip.MustParsePrefix("::1/128"),            // IPv6 loopback
	netip.MustParsePrefix("64:ff9b::/96"),       // NAT64 well-known prefix (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"),     // NAT64 local-use prefix (RFC 8215)
	netip.MustParsePrefix("100::/64"),           // discard-only
	netip.MustParsePrefix("fd00:ec2::254/128"),  // AWS IPv6 IMDS
	netip.MustParsePrefix("fe80::/10"),          // IPv6 link-local
	netip.MustParsePrefix("ff00::/8"),           // IPv6 multicast
}

// HostInterfaceAddrs returns all IP addresses currently configured on local host interfaces.
func HostInterfaceAddrs() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, addr.Unmap())
		}
	}
	return out
}

// IsBlockedIP returns true when addr falls in any private, loopback, link-local, CGNAT/Tailscale,
// NAT64, multicast, reserved, or host-interface range. IPv4-mapped IPv6 addresses are unmapped
// before checking so ::ffff:127.0.0.1 and ::ffff:169.254.169.254 are always blocked.
func IsBlockedIP(addr netip.Addr, hostIPs []netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	unmapped := addr.Unmap()
	if unmapped.IsLoopback() || unmapped.IsUnspecified() || unmapped.IsLinkLocalUnicast() ||
		unmapped.IsLinkLocalMulticast() || unmapped.IsMulticast() || unmapped.IsPrivate() {
		return true
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(unmapped) {
			return true
		}
	}
	for _, h := range hostIPs {
		if h.Unmap() == unmapped {
			return true
		}
	}
	return false
}

// IsBlockedPrivateAllowedIP relaxes RFC1918, CGNAT/Tailscale (100.64.0.0/10), and IPv6 ULA
// (fc00::/7) for explicitly authorized self-hosted Git forges while still blocking unspecified,
// loopback, link-local/cloud metadata, NAT64, multicast, reserved, and local host interface IPs.
func IsBlockedPrivateAllowedIP(addr netip.Addr, hostIPs []netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	unmapped := addr.Unmap()
	if unmapped.IsLoopback() || unmapped.IsUnspecified() || unmapped.IsLinkLocalUnicast() ||
		unmapped.IsLinkLocalMulticast() || unmapped.IsMulticast() {
		return true
	}
	for _, prefix := range privateAllowedBlockedPrefixes {
		if prefix.Contains(unmapped) {
			return true
		}
	}
	for _, h := range hostIPs {
		if h.Unmap() == unmapped {
			return true
		}
	}
	return false
}

// NewPinnedDialer returns a net.Dialer whose Control hook validates the exact resolved IP
// immediately prior to connect(2), defeating DNS rebinding attacks.
func NewPinnedDialer(timeout time.Duration, hostIPs func() []netip.Addr) *net.Dialer {
	return newPinnedDialerWithCheck(timeout, hostIPs, IsBlockedIP)
}

// NewPrivateAllowedPinnedDialer returns a net.Dialer for self-hosted Git forges authorized with
// allow_private_upstream=true. It still blocks loopback, link-local/metadata, NAT64, multicast,
// reserved, unspecified, and local host interface IPs immediately prior to connect(2).
func NewPrivateAllowedPinnedDialer(timeout time.Duration, hostIPs func() []netip.Addr) *net.Dialer {
	return newPinnedDialerWithCheck(timeout, hostIPs, IsBlockedPrivateAllowedIP)
}

func newPinnedDialerWithCheck(
	timeout time.Duration,
	hostIPs func() []netip.Addr,
	isBlocked func(netip.Addr, []netip.Addr) bool,
) *net.Dialer {
	if hostIPs == nil {
		hostIPs = HostInterfaceAddrs
	}
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: invalid address %q", ErrBlockedIP, address)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("%w: unparseable IP %q", ErrBlockedIP, host)
			}
			if isBlocked(addr, hostIPs()) {
				return fmt.Errorf("%w: %s", ErrBlockedIP, addr.String())
			}
			return nil
		},
	}
}
