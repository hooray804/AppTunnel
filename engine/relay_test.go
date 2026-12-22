package main

import (
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// connectVia opens an authenticated SOCKS5 connection through tun to a
// loopback port and returns it ready for data.
func connectVia(t *testing.T, addr string, port int) *net.TCPConn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if code := socksHandshake(t, c, "user", "p:a:ss", port); code != socksRepSuccess {
		t.Fatalf("SOCKS reply %d", code)
	}
	return c.(*net.TCPConn)
}

func serveOnce(t *testing.T, handle func(*net.TCPConn)) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(c.(*net.TCPConn))
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitRelays(tun *Tunnel, want int64, within time.Duration) bool {
	for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if tun.stats.activeConns.Load() == want {
			return true
		}
	}
	return tun.stats.activeConns.Load() == want
}

// An upstream that never reacts to the client going away must not keep the
// relay (and its socket) forever.
func TestRelayEndsWhenClientIsGone(t *testing.T) {
	for name, reset := range map[string]bool{"closed": false, "reset": true} {
		t.Run(name, func(t *testing.T) {
			hold := make(chan struct{})
			defer close(hold)
			port := serveOnce(t, func(c *net.TCPConn) { <-hold; _ = c.Close() })
			tun, addr := newTestTunnel(t)
			if reset {
				tun.halfCloseIdle = time.Hour // must not depend on the idle limit
			} else {
				tun.halfCloseIdle = 100 * time.Millisecond
			}
			c := connectVia(t, addr, port)
			if !waitRelays(tun, 1, time.Second) {
				t.Fatal("relay did not start")
			}
			if reset {
				_ = c.SetLinger(0)
			}
			_ = c.Close()
			if !waitRelays(tun, 0, 3*time.Second) {
				t.Fatal("relay still running after the client left")
			}
		})
	}
}

// A client that only finished sending still gets a slow answer in full.
func TestRelayKeepsHalfClosedClientWhileDataArrives(t *testing.T) {
	const chunks = 12
	port := serveOnce(t, func(c *net.TCPConn) {
		defer c.Close()
		_, _ = io.Copy(io.Discard, c) // until the client's FIN
		for i := 0; i < chunks; i++ {
			time.Sleep(50 * time.Millisecond)
			_, _ = io.WriteString(c, "chunk;")
		}
	})
	tun, addr := newTestTunnel(t)
	tun.halfCloseIdle = 300 * time.Millisecond // shorter than the whole answer
	c := connectVia(t, addr, port)
	defer c.Close()
	_, _ = io.WriteString(c, "request")
	_ = c.CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != strings.Repeat("chunk;", chunks) {
		t.Fatalf("got %q, %v", got, err)
	}
}

// Idle connections whose client is still there are never expired.
func TestRelayKeepsIdleOpenConnection(t *testing.T) {
	port := startEchoServer(t)
	tun, addr := newTestTunnel(t)
	tun.halfCloseIdle = 50 * time.Millisecond
	c := connectVia(t, addr, port)
	defer c.Close()
	time.Sleep(400 * time.Millisecond)
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("idle connection broke: %q %v", buf, err)
	}
}

// The same over the real netstack, whose blocked reads must wake up too.
func TestE2ERelayEndsWithSilentServer(t *testing.T) {
	tun, peer := startE2ETunnel(t)
	tun.halfCloseIdle = 200 * time.Millisecond
	ln, err := peer.tnet.ListenTCPAddrPort(netip.AddrPortFrom(peerAddr, 9000))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		var held []net.Conn // never read, never closed
		for {
			c, err := ln.Accept()
			if err != nil {
				_ = held
				return
			}
			held = append(held, c)
		}
	}()
	for i := 0; i < 20; i++ {
		c, code := socksConnectDomain(t, tun.Port(), peerAddr.String(), 9000)
		if code != 0 {
			t.Fatalf("SOCKS reply %d (i=%d, status %v)", code, i, tun.Status())
		}
		if i%2 == 0 {
			_ = c.(*net.TCPConn).SetLinger(0)
		}
		_ = c.Close()
	}
	if !waitRelays(tun, 0, 5*time.Second) {
		t.Fatalf("%d relays left", tun.stats.activeConns.Load())
	}
}

// A client that sends everything, closes and leaves (FTP-style upload) must
// not lose what the slow server has not read yet when the idle limit ends
// the relay.
func TestE2ERelayDeliversUploadAfterIdleLimit(t *testing.T) {
	tun, peer := startE2ETunnel(t)
	tun.halfCloseIdle = 100 * time.Millisecond
	ln, err := peer.tnet.ListenTCPAddrPort(netip.AddrPortFrom(peerAddr, 9001))
	if err != nil {
		t.Fatal(err)
	}
	const size = 300_000
	got := make(chan int64, 1)
	release := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- -1
			return
		}
		defer c.Close()
		<-release // reads only after the relay is gone
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, _ := io.Copy(io.Discard, c)
		got <- n
	}()
	c, code := socksConnectDomain(t, tun.Port(), peerAddr.String(), 9001)
	if code != 0 {
		t.Fatalf("SOCKS reply %d", code)
	}
	if _, err := c.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if !waitRelays(tun, 0, 5*time.Second) {
		t.Fatal("relay did not end")
	}
	close(release)
	if n := <-got; n != size {
		t.Fatalf("server received %d of %d bytes", n, size)
	}
}
