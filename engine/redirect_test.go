package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// dialRegistered binds a free loopback source port, lets register record it
// and connects to dstPort, retrying if the port was taken in between.
func dialRegistered(t *testing.T, dstPort int, register func(srcPort int)) (net.Conn, error) {
	t.Helper()
	var lastErr error
	for attempt := 0; attempt < 8; attempt++ {
		src := freeLoopbackPort(t)
		register(src)
		c, err := dialFrom(t, src, dstPort)
		if err == nil || !errors.Is(err, syscall.EADDRINUSE) {
			return c, err
		}
		lastErr = err
	}
	return nil, lastErr
}

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func newTestRedirect(t *testing.T, tun *Tunnel) (*redirectService, *auxServer, *auxServer) {
	t.Helper()
	svc := &redirectService{
		table:       newRedirectTable(),
		tunnel:      func(time.Duration) *Tunnel { return tun },
		waitTimeout: time.Second,
	}
	redir, err := startAuxServer("tcp4", "127.0.0.1", svc.handleRedirect)
	if err != nil {
		t.Fatal(err)
	}
	web, err := startAuxServer("tcp4", "127.0.0.1", svc.handleWebKit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		redir.Close()
		web.Close()
	})
	return svc, redir, web
}

// dialFrom connects from a fixed loopback source port, like the connect()
// hook does after binding the app's socket.
func dialFrom(t *testing.T, srcPort, dstPort int) (net.Conn, error) {
	t.Helper()
	d := net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: srcPort},
		Timeout:   3 * time.Second,
	}
	return d.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(dstPort)))
}

func TestRedirectRelaysToRegisteredDestination(t *testing.T) {
	echoPort := startEchoServer(t)
	tun, _ := newTestTunnel(t)
	svc, redir, _ := newTestRedirect(t, tun)

	var k redirectKey
	c, err := dialRegistered(t, redir.port, func(src int) {
		k = redirectKey{port: uint16(src)}
		svc.table.register(k, netip.MustParseAddrPort("127.0.0.1:"+strconv.Itoa(echoPort)))
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	payload := bytes.Repeat([]byte("cronet"), 20000)
	go func() { _, _ = c.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("redirected payload mismatch")
	}
	if dst, ok := svc.table.lookup(k); !ok || dst.Port() != uint16(echoPort) {
		t.Fatalf("lookup during connection = %v %v", dst, ok)
	}
	if tun.stats.redirConns.Load() != 1 {
		t.Fatalf("expected redirConns=1, got %d", tun.stats.redirConns.Load())
	}

	_ = c.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, ok := svc.table.lookup(k); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("redirect entry not released after close")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRedirectRejectsUnregisteredSource(t *testing.T) {
	tun, _ := newTestTunnel(t)
	_, redir, _ := newTestRedirect(t, tun)
	c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(redir.port)), 3*time.Second)
	if err != nil {
		return // reset during the handshake is fine
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || isTimeoutErr(err) {
		t.Fatalf("expected unregistered connection to be dropped, got %v", err)
	}
}

func TestRedirectFailsClosedWithoutTunnel(t *testing.T) {
	svc, redir, _ := newTestRedirect(t, nil)
	c, err := dialRegistered(t, redir.port, func(src int) {
		svc.table.register(redirectKey{port: uint16(src)}, netip.MustParseAddrPort("192.0.2.1:443"))
	})
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || isTimeoutErr(err) {
		t.Fatalf("expected connection to be dropped without a tunnel, got %v", err)
	}
}

func TestWebKitListenerAcceptsNoAuthSOCKS5(t *testing.T) {
	echoPort := startEchoServer(t)
	tun, _ := newTestTunnel(t)
	_, _, web := newTestRedirect(t, tun)

	c, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(web.port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	// WebKit offers only "no authentication".
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil || resp[1] != 0x00 {
		t.Fatalf("expected no-auth method accepted, got %x %v", resp, err)
	}
	// CONNECT by domain name, as WebKit does (DNS resolved inside the tunnel).
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len("localhost"))}
	req = append(req, "localhost"...)
	req = binary.BigEndian.AppendUint16(req, uint16(echoPort))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != socksRepSuccess {
		t.Fatalf("expected success, got %x %v", reply, err)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo through WebKit listener failed: %q %v", got, err)
	}
	if tun.stats.webConns.Load() != 1 {
		t.Fatalf("expected webConns=1, got %d", tun.stats.webConns.Load())
	}
}

func TestMainListenerStillRequiresAuth(t *testing.T) {
	_, addr := newTestTunnel(t)
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil || resp[1] != 0xFF {
		t.Fatalf("authenticated listener must refuse no-auth, got %x %v", resp, err)
	}
}

func TestRegisterRedirectUnmapsAndValidates(t *testing.T) {
	mapped := netip.MustParseAddr("::ffff:203.0.113.7").As16()
	if err := registerRedirect(true, 40000, mapped[:], 443); err != nil {
		t.Fatal(err)
	}
	dst, ok := redirTable.lookup(redirectKey{v6: true, port: 40000})
	if !ok || dst.String() != "203.0.113.7:443" {
		t.Fatalf("got %v %v", dst, ok)
	}
	if err := registerRedirect(false, 40001, []byte{1, 2, 3}, 443); err == nil {
		t.Fatal("expected bad address length to be rejected")
	}
	if err := registerRedirect(false, 0, []byte{1, 2, 3, 4}, 443); err == nil {
		t.Fatal("expected port 0 to be rejected")
	}
}

func TestRedirectTablePrunesStaleEntries(t *testing.T) {
	rt := newRedirectTable()
	old := time.Now().Add(-2 * redirectStaleAfter)
	for i := 0; i < redirectTableSoftLimit; i++ {
		rt.m[redirectKey{port: uint16(i + 1)}] = &redirectEntry{created: old}
	}
	rt.m[redirectKey{port: 60000}] = &redirectEntry{created: old, accepted: true}
	rt.register(redirectKey{port: 61000}, netip.MustParseAddrPort("192.0.2.1:80"))
	if rt.size() != 2 {
		t.Fatalf("expected stale pending entries pruned, size=%d", rt.size())
	}
}

func TestServeAuxListenerKeepsReservedPort(t *testing.T) {
	for _, tc := range []struct{ network, host string }{{"tcp4", "127.0.0.1"}, {"tcp6", "::1"}} {
		ln, err := net.Listen(tc.network, net.JoinHostPort(tc.host, "0"))
		if err != nil {
			if tc.network == "tcp6" {
				continue // no IPv6 loopback on this host
			}
			t.Fatal(err)
		}
		want := ln.Addr().(*net.TCPAddr).Port
		got := make(chan struct{}, 1)
		s, err := serveAuxListener(ln, func(c net.Conn) { _ = c.Close(); got <- struct{}{} })
		if err != nil {
			t.Fatal(err)
		}
		if s.port != want || s.network != tc.network {
			t.Fatalf("%s: got %s port %d, want port %d", tc.network, s.network, s.port, want)
		}
		// Health check must not disturb a working listener.
		s.healthCheck()
		<-got
		c, err := net.Dial(tc.network, net.JoinHostPort(tc.host, strconv.Itoa(want)))
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		select {
		case <-got:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: aux listener did not accept", tc.network)
		}
		s.Close()
	}
}
