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
		dials     int64
		started   time.Time
		want      bool
	}{
		{"sending, nothing back, stale session", wgCounters{stale, 100, 100}, wgCounters{stale, 100, 400}, 0, started, true},
		{"sending, nothing back, no handshake ever", wgCounters{time.Time{}, 0, 100}, wgCounters{time.Time{}, 0, 300}, 0, started, true},
		{"no handshake yet but just started", wgCounters{time.Time{}, 0, 100}, wgCounters{time.Time{}, 0, 300}, 0, now.Add(-5 * time.Second), false},
		{"idle tunnel with old handshake", wgCounters{stale, 100, 400}, wgCounters{stale, 100, 400}, 0, started, false},
		{"receiving data", wgCounters{stale, 100, 100}, wgCounters{stale, 900, 400}, 0, started, false},
		{"socket dead (sends fail), app dialing, stale session", wgCounters{stale, 100, 400}, wgCounters{stale, 100, 400}, 3, started, true},
		{"socket dead, app dialing, never handshaked", wgCounters{time.Time{}, 0, 0}, wgCounters{time.Time{}, 0, 0}, 2, started, true},
		{"app dialing, data flowing", wgCounters{stale, 100, 400}, wgCounters{stale, 500, 400}, 3, started, false},
		{"app dialing, recent handshake", wgCounters{fresh, 100, 400}, wgCounters{fresh, 100, 400}, 3, started, false},
		{"recent handshake, waiting on reply", wgCounters{fresh, 100, 100}, wgCounters{fresh, 100, 400}, 0, started, false},
	}
	for _, tc := range cases {
		if got := wgLooksStuck(tc.prev, tc.cur, tc.dials, now, tc.started); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestStallDetector(t *testing.T) {
	t0 := time.Now()
	hs := t0.Add(-60 * time.Second)
	d := stallDetector{lastRx: 100, rxChangedAt: t0, lastDials: 0}
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }

	if d.observe(wgCounters{hs, 100, 0}, 0, at(5)) {
		t.Fatal("idle tunnel flagged")
	}
	if d.observe(wgCounters{hs, 100, 0}, 2, at(10)) {
		t.Fatal("flagged on the tick the dial started")
	}
	if d.observe(wgCounters{hs, 100, 0}, 3, at(15)) {
		t.Fatal("flagged before stallAfterDial")
	}
	if !d.observe(wgCounters{hs, 100, 0}, 3, at(20)) {
		t.Fatal("dials with no rx for 10 s not flagged")
	}

	// Any rx clears it.
	d = stallDetector{lastRx: 100, rxChangedAt: t0}
	d.observe(wgCounters{hs, 100, 0}, 1, at(5))
	if d.observe(wgCounters{hs, 180, 0}, 2, at(20)) {
		t.Fatal("flagged although data arrived")
	}
	// A fresh handshake means the peer is answering.
	d = stallDetector{lastRx: 100, rxChangedAt: t0}
	d.observe(wgCounters{hs, 100, 0}, 1, at(5))
	if d.observe(wgCounters{at(18), 100, 0}, 1, at(20)) {
		t.Fatal("flagged right after a handshake")
	}
	// After reset, a new window is needed.
	d = stallDetector{lastRx: 100, rxChangedAt: t0}
	d.observe(wgCounters{hs, 100, 0}, 1, at(5))
	d.reset(at(20))
	if d.observe(wgCounters{hs, 100, 0}, 1, at(25)) {
		t.Fatal("flagged right after reset without new dials")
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
