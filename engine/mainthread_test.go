package main

import (
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// holdPort binds addr without listening, so probes are refused and binding
// it again fails, until the returned func is called.
func holdPort(t *testing.T, port int) func() {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	var bindErr error
	for i := 0; i < 50; i++ { // the closed listener may need a moment
		if bindErr = syscall.Bind(fd, &syscall.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); bindErr == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if bindErr != nil {
		_ = syscall.Close(fd)
		t.Fatal(bindErr)
	}
	return func() { _ = syscall.Close(fd) }
}

const mainThreadBudget = time.Second

func reachable(port int, within time.Duration) bool {
	for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second); err == nil {
			_ = c.Close()
			return true
		}
	}
	return false
}

// Returning to the foreground re-binds on the main thread. If the port is
// taken, that must not hold the app up, and the port must still come back.
func TestEnsureAuxListenerDoesNotBlock(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	s := &auxServer{network: "tcp4", host: "127.0.0.1", port: port, ln: ln, handle: func(c net.Conn) { _ = c.Close() }}
	t.Cleanup(s.Close)
	_ = ln.Close() // reclaimed; its accept loop is gone too
	release := holdPort(t, port)

	start := time.Now()
	s.ensure()
	if d := time.Since(start); d > mainThreadBudget {
		t.Fatalf("caller blocked for %v", d)
	}
	time.Sleep(200 * time.Millisecond)
	release()
	if !reachable(port, 5*time.Second) {
		t.Fatal("listener did not come back in the background")
	}

	// The normal case: back before the call returns.
	s.mu.Lock()
	_ = s.ln.Close()
	s.mu.Unlock()
	s.ensure()
	if !reachable(port, 100*time.Millisecond) {
		t.Fatal("listener not re-bound synchronously")
	}
}

func TestEnsureMainListenerDoesNotBlock(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	tun := &Tunnel{user: []byte("u"), pass: []byte("p"), listener: ln, port: port, conns: make(map[net.Conn]struct{})}
	t.Cleanup(func() {
		tun.closed.Store(true)
		tun.mu.Lock()
		_ = tun.listener.Close()
		tun.mu.Unlock()
	})
	_ = ln.Close()
	release := holdPort(t, port)

	start := time.Now()
	tun.ensureListener()
	if d := time.Since(start); d > mainThreadBudget {
		t.Fatalf("caller blocked for %v", d)
	}
	time.Sleep(200 * time.Millisecond)
	release()
	if !reachable(port, 5*time.Second) {
		t.Fatal("listener did not come back in the background")
	}
	if n := tun.stats.relistens.Load(); n != 1 {
		t.Fatalf("re-bound %d times", n)
	}
	tun.ensureListener() // healthy: left alone
	if n := tun.stats.relistens.Load(); n != 1 {
		t.Fatalf("healthy listener re-bound (%d)", n)
	}
}

// The settings screen asks for the status on the main thread, also while a
// start waits up to 10 s for the endpoint's DNS holding apiMu.
func TestStatusDoesNotWaitForStart(t *testing.T) {
	setInitErr("previous failure")
	t.Cleanup(func() { setInitErr("") })
	apiMu.Lock()
	defer apiMu.Unlock()
	done := make(chan struct{})
	go func() {
		ATN_FreeString(ATN_GetStatus())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(mainThreadBudget):
		t.Fatal("status query waited for the start in progress")
	}
	if got := initErr(); got != "previous failure" {
		t.Fatalf("start error lost: %q", got)
	}
}
