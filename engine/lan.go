package main

import (
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// lanBypass is the host's "LAN exception" setting, set before the engine
// starts. Network.framework proxies can exclude names (.local) but not
// address ranges, so requests to a private address arrive here like any other.
var lanBypass atomic.Bool

// interfaceAddrs is swappable in tests.
var interfaceAddrs = net.InterfaceAddrs

// isAttachedLAN reports whether host is a private address literal on a
// network this device is attached to right now (a printer, a Chromecast).
// Private addresses elsewhere may live behind the WireGuard server and keep
// going through the tunnel.
func isAttachedLAN(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsPrivate() && !ip.IsLinkLocalUnicast() {
		return false
	}
	addrs, err := interfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.Contains(ip.AsSlice()) {
			return true
		}
	}
	return false
}

// lanDialTimeout is plenty for a device on the same network, one waking from
// Wi-Fi power save included; past it the tunnel gets its turn.
const lanDialTimeout = 3 * time.Second

func dialLAN(address string) (net.Conn, error) {
	return net.DialTimeout("tcp", address, lanDialTimeout)
}
