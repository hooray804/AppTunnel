package main

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func withInterfaces(t *testing.T, cidrs ...string) {
	t.Helper()
	var addrs []net.Addr
	for _, c := range cidrs {
		ip, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		addrs = append(addrs, &net.IPNet{IP: ip, Mask: n.Mask})
	}
	saved, savedBypass := interfaceAddrs, lanBypass.Load()
	interfaceAddrs = func() ([]net.Addr, error) { return addrs, nil }
	t.Cleanup(func() { interfaceAddrs = saved; lanBypass.Store(savedBypass) })
}

func TestIsAttachedLAN(t *testing.T) {
	withInterfaces(t, "127.0.0.1/8", "192.168.0.23/24", "10.112.5.9/32", "fd12:3456::7/64", "fe80::1/64", "203.0.113.10/24")
	for host, want := range map[string]bool{
		"192.168.0.1":        true,
		"192.168.0.23":       true, // the device itself
		"::ffff:192.168.0.1": true,
		"fd12:3456::1":       true,
		"192.168.1.10":       false, // e.g. a home network behind the WireGuard server
		"10.0.0.1":           false, // cellular interfaces are /32
		"10.112.5.1":         false,
		"172.16.0.1":         false,
		"fd99::1":            false,
		"203.0.113.1":        false, // public, even though on this network
		"127.0.0.1":          false, // never proxied, and not ours to dial
		"8.8.8.8":            false,
		"router.local":       false,
		"example.com":        false,
		"192.168.0":          false,
		"":                   false,
	} {
		if got := isAttachedLAN(host); got != want {
			t.Errorf("isAttachedLAN(%q) = %v, want %v", host, got, want)
		}
	}
	interfaceAddrs = func() ([]net.Addr, error) { return nil, errors.New("denied") }
	if isAttachedLAN("192.168.0.1") {
		t.Error("without interface information everything must stay in the tunnel")
	}
}

// Through the real tunnel: private networks behind the server stay reachable,
// also when the device sits on a network that uses the same range.
func TestE2ELANExceptionKeepsTunnelPrivateNetworks(t *testing.T) {
	tun, _ := startE2ETunnel(t)
	try := func() (int64, byte) {
		before := tun.stats.totalConns.Load()
		c, code := socksConnectDomain(t, tun.Port(), peerAddr.String(), 7) // 10.77.0.1, echo
		if code == 0 {
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(c, "ping"); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(c, make([]byte, 4)); err != nil {
				t.Fatal(err)
			}
			_ = c.Close()
		}
		return tun.stats.totalConns.Load() - before, code
	}

	withInterfaces(t, "192.168.0.23/24")
	lanBypass.Store(true)
	if n, code := try(); n != 1 || code != 0 {
		t.Fatalf("private network behind the server must be tunneled: dials=%d code=%d", n, code)
	}
	// Same address while the device sits on that network, exception off.
	withInterfaces(t, "10.77.0.50/24")
	lanBypass.Store(false)
	if n, code := try(); n != 1 || code != 0 {
		t.Fatalf("exception off: must be tunneled: dials=%d code=%d", n, code)
	}
	// Exception on: nobody answers locally, so the tunnel takes over.
	lanBypass.Store(true)
	if n, code := try(); n != 1 || code != 0 {
		t.Fatalf("same range on both sides: must fall back to the tunnel: dials=%d code=%d", n, code)
	}
}

// Attached networks are dialed directly and must not count as tunnel dials,
// or the watchdog would take them for a stalled tunnel.
func TestLANExceptionDialsDirectly(t *testing.T) {
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	// A private address of this host, if it has one.
	var private *net.IPNet
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() && ip.Unmap().IsPrivate() {
				private = n
			}
		}
	}
	if private == nil {
		t.Skip("no private IPv4 address on this host")
	}
	tun, _ := newTestTunnel(t)
	tun.dial = nil // a tunnel dial would panic
	withInterfaces(t, private.String())
	lanBypass.Store(true)
	c, lh, err := tun.dialLogged(connSrcApp, private.IP.String(), ln.Addr().(*net.TCPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	lh.finish(nil)
	if n := tun.stats.totalConns.Load(); n != 0 {
		t.Fatalf("LAN connection counted as %d tunnel dials", n)
	}
}
