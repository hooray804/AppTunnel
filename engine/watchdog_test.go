package main

import (
	"net"
	"strconv"
	"testing"
	"time"
)

func TestWGLooksStuck(t *testing.T) {
	now := time.Now()
	started := now.Add(-10 * time.Minute)
	fresh := now.Add(-30 * time.Second)
	stale := now.Add(-4 * time.Minute)
	cases := []struct {
		name      string
		prev, cur wgCounters
		started   time.Time
		want      bool
	}{
		{"sending, nothing back, stale session", wgCounters{stale, 100, 100}, wgCounters{stale, 100, 400}, started, true},
		{"sending, nothing back, no handshake ever", wgCounters{time.Time{}, 0, 100}, wgCounters{time.Time{}, 0, 300}, started, true},
		{"no handshake yet but just started", wgCounters{time.Time{}, 0, 100}, wgCounters{time.Time{}, 0, 300}, now.Add(-5 * time.Second), false},
		{"idle tunnel with old handshake", wgCounters{stale, 100, 400}, wgCounters{stale, 100, 400}, started, false},
		{"receiving data", wgCounters{stale, 100, 100}, wgCounters{stale, 900, 400}, started, false},
		{"recent handshake, waiting on reply", wgCounters{fresh, 100, 100}, wgCounters{fresh, 100, 400}, started, false},
	}
	for _, tc := range cases {
		if got := wgLooksStuck(tc.prev, tc.cur, now, tc.started); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestProbeLoopbackDistinguishesDeadFromAlive(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if probeLoopback("tcp4", "127.0.0.1", port) {
		t.Fatal("live listener reported dead")
	}
	_ = ln.Close()
	if !probeLoopback("tcp4", "127.0.0.1", port) {
		t.Fatal("closed listener not reported dead")
	}
}

// A listener the OS reclaimed silently (no error ever reaches the accept
// loop) must be re-bound on the same port by the health check.
func TestCheckListenerRebindsSilentlyDeadListener(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tun := &Tunnel{
		user:     []byte("u"),
		pass:     []byte("p"),
		listener: ln,
		port:     ln.Addr().(*net.TCPAddr).Port,
		conns:    make(map[net.Conn]struct{}),
	}
	t.Cleanup(func() {
		tun.closed.Store(true)
		tun.mu.Lock()
		_ = tun.listener.Close()
		tun.mu.Unlock()
	})
	// No accept loop on ln: closing it mimics a reclaimed socket whose
	// failure is never reported.
	_ = ln.Close()

	tun.checkListener()

	tun.mu.Lock()
	replaced := tun.listener != ln
	tun.mu.Unlock()
	if !replaced || tun.stats.relistens.Load() != 1 {
		t.Fatalf("listener not re-bound (replaced=%v relistens=%d)", replaced, tun.stats.relistens.Load())
	}
	c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(tun.port)), 2*time.Second)
	if err != nil {
		t.Fatalf("re-bound listener not reachable on the same port: %v", err)
	}
	_ = c.Close()

	// A healthy listener must be left alone.
	tun.checkListener()
	if tun.stats.relistens.Load() != 1 {
		t.Fatalf("healthy listener was re-bound again")
	}
}
