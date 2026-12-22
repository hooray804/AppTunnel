package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// startEchoServer starts a TCP echo server on loopback and returns its port.
func startEchoServer(t *testing.T) int {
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
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// newTestTunnel returns a Tunnel whose upstream dialer is the host network,
// listening on a loopback port, so SOCKS5/HTTP handlers run end to end.
func newTestTunnel(t *testing.T) (*Tunnel, string) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var d net.Dialer
	tun := &Tunnel{
		user:        []byte("user"),
		pass:        []byte("p:a:ss"),
		listener:    ln,
		port:        ln.Addr().(*net.TCPAddr).Port,
		conns:       make(map[net.Conn]struct{}),
		dialTimeout: 2 * time.Second,
		dial:        d.DialContext,
	}
	t.Cleanup(func() {
		tun.closed.Store(true)
		tun.mu.Lock()
		_ = tun.listener.Close()
		for c := range tun.conns {
			_ = c.Close()
		}
		tun.mu.Unlock()
	})
	go tun.acceptLoop(ln)
	return tun, ln.Addr().String()
}

func socksHandshake(t *testing.T, c net.Conn, user, pass string, port int) byte {
	t.Helper()
	if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil || resp[1] != 0x02 {
		t.Fatalf("method selection failed: %x %v", resp, err)
	}
	auth := []byte{0x01, byte(len(user))}
	auth = append(auth, user...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	if _, err := c.Write(auth); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatal(err)
	}
	if resp[1] != 0x00 {
		return resp[1]
	}
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(req[8:], uint16(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	return reply[1]
}

func TestSOCKS5RelaysData(t *testing.T) {
	echoPort := startEchoServer(t)
	tun, addr := newTestTunnel(t)

	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	if rep := socksHandshake(t, c, "user", "p:a:ss", echoPort); rep != socksRepSuccess {
		t.Fatalf("expected success reply, got %#x", rep)
	}
	payload := bytes.Repeat([]byte("apptunnel"), 10000) // > one relay buffer
	go func() { _, _ = c.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echoed payload mismatch")
	}
	if tun.stats.socksConns.Load() != 1 {
		t.Fatalf("expected socksConns=1, got %d", tun.stats.socksConns.Load())
	}
}

func TestSOCKS5RejectsWrongPassword(t *testing.T) {
	_, addr := newTestTunnel(t)
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if rep := socksHandshake(t, c, "user", "wrong", 1); rep != 0x01 {
		t.Fatalf("expected auth failure 0x01, got %#x", rep)
	}
}

func TestSOCKS5ReportsConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	_, addr := newTestTunnel(t)
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if rep := socksHandshake(t, c, "user", "p:a:ss", closedPort); rep != socksRepConnRefused {
		t.Fatalf("expected connection refused reply, got %#x", rep)
	}
}

func TestHTTPConnectRelaysPipelinedData(t *testing.T) {
	echoPort := startEchoServer(t)
	tun, addr := newTestTunnel(t)

	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	cred := base64.StdEncoding.EncodeToString([]byte("user:p:a:ss"))
	// Send the request and the first payload bytes in one write so they land
	// in the handler's bufio buffer and must be forwarded by relay.
	req := fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic %s\r\n\r\nhello", echoPort, cred)
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, " 200 ") {
		t.Fatalf("expected 200, got %q (%v)", status, err)
	}
	if blank, _ := br.ReadString('\n'); blank != "\r\n" {
		t.Fatalf("expected end of headers, got %q", blank)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "hello" {
		t.Fatalf("pipelined bytes not relayed: %q %v", got, err)
	}
	// The echo can arrive before the relay has counted what it just wrote.
	for deadline := time.Now().Add(3 * time.Second); tun.stats.txBytes.Load() < 5; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("txBytes not counted: %d", tun.stats.txBytes.Load())
		}
	}
}

func TestHTTPConnectRejectsOversizedHeaderLine(t *testing.T) {
	tun := &Tunnel{user: []byte("u"), pass: []byte("p")}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan struct{})
	go func() {
		tun.handleHTTPConnect(c1, bufio.NewReaderSize(c1, 4096), true)
		close(done)
	}()

	// One 32 KiB line with no newline: must be rejected without buffering it all.
	go func() { _, _ = c2.Write(append([]byte("CONNECT "), bytes.Repeat([]byte("a"), 32*1024)...)) }()
	line, err := bufio.NewReader(c2).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, "431") {
		t.Fatalf("expected 431, got %q", line)
	}
	<-done
	if tun.stats.badReq.Load() != 1 {
		t.Fatalf("expected badReq=1, got %d", tun.stats.badReq.Load())
	}
}

func TestHTTPConnectRejectsTooManyHeaderLines(t *testing.T) {
	tun := &Tunnel{user: []byte("u"), pass: []byte("p")}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan struct{})
	go func() {
		tun.handleHTTPConnect(c1, bufio.NewReader(c1), true)
		close(done)
	}()
	go func() {
		_, _ = io.WriteString(c2, "CONNECT a:1 HTTP/1.1\r\n"+strings.Repeat("X: y\r\n", 100)+"\r\n")
	}()
	line, err := bufio.NewReader(c2).ReadString('\n')
	if err != nil || !strings.Contains(line, "431") {
		t.Fatalf("expected 431, got %q (%v)", line, err)
	}
	<-done
}

func TestSocksReplyCodeMapping(t *testing.T) {
	cases := []struct {
		err  error
		want byte
	}{
		{&net.DNSError{Err: "no such host", Name: "x"}, socksRepHostUnreachable},
		{&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, socksRepConnRefused},
		{errors.New("connect tcp 1.2.3.4:80: connection was refused"), socksRepConnRefused},
		{&net.OpError{Op: "dial", Err: syscall.ENETUNREACH}, socksRepNetUnreachable},
		{context.DeadlineExceeded, socksRepHostUnreachable},
		{errors.New("something else"), socksRepGeneralFailure},
	}
	for _, tc := range cases {
		if got := socksReplyCode(tc.err); got != tc.want {
			t.Errorf("socksReplyCode(%v) = %#x, want %#x", tc.err, got, tc.want)
		}
	}
}

func TestParkedListenerResetsThenHandsOver(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	p := parkListener(ln)
	if p == nil {
		t.Fatal("expected a parked listener")
	}

	// While parked, connections are reset immediately: either the dial
	// itself sees the RST or the first read does, but nothing may hang.
	if c, err := net.DialTimeout("tcp4", addr, 3*time.Second); err == nil {
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || isTimeoutErr(err) {
			t.Fatalf("expected parked connection to be closed promptly, got %v", err)
		}
		_ = c.Close()
	} else if isTimeoutErr(err) {
		t.Fatalf("dial to parked listener hung: %v", err)
	}

	// The port must still be ours: binding it again has to fail.
	if l2, err := net.Listen("tcp4", addr); err == nil {
		_ = l2.Close()
		t.Fatal("parked port was released")
	}

	got := p.take()
	if got == nil {
		t.Fatal("take returned nil for a healthy listener")
	}
	defer got.Close()
	accepted := make(chan error, 1)
	go func() {
		c, err := got.Accept()
		if err == nil {
			_ = c.Close()
		}
		accepted <- err
	}()
	c2, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatalf("accept after take failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("listener did not accept after take (deadline not cleared?)")
	}
}

// The host hands over its reserved socket with an empty configuration when
// there is nothing to connect with (selected profile emptied): the start must
// fail but keep the port, or another app could bind it and receive the
// requests still pointed at it.
func TestStartWithoutConfigKeepsReservedPort(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	f, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Dup(int(f.Fd())) // the engine takes ownership of this one
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	_ = ln.Close()

	// cgo types cannot be named in a test file, hence reflect. nil strings
	// read as "".
	start := reflect.ValueOf(ATN_StartTunnel)
	args := make([]reflect.Value, start.Type().NumIn())
	for i := range args {
		args[i] = reflect.Zero(start.Type().In(i))
	}
	args[3] = reflect.ValueOf(fd).Convert(start.Type().In(3))
	if rc := start.Call(args)[0].Int(); rc != -1 {
		t.Fatalf("start without configuration returned %d", rc)
	}
	t.Cleanup(func() {
		apiMu.Lock()
		defer apiMu.Unlock()
		if ln := takeParkedLocked(); ln != nil {
			_ = ln.Close()
		}
	})

	if l2, err := net.Listen("tcp4", addr); err == nil {
		_ = l2.Close()
		t.Fatal("reserved port was released")
	}
	c, err := net.DialTimeout("tcp4", addr, 3*time.Second)
	if err != nil {
		if isTimeoutErr(err) {
			t.Fatalf("connection hung: %v", err)
		}
		return // reset during the dial: refused at once
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || isTimeoutErr(err) {
		t.Fatalf("expected an immediate reset, got %v", err)
	}
}
