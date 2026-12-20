package main

import (
	"bytes"
	"crypto/tls"
	"errors"
	"math/rand"
	"net"
	"strings"
	"testing"
	"time"
)

func enableConnLog(t *testing.T) {
	t.Helper()
	connLogger.clear()
	connLogger.setEnabled(true)
	t.Cleanup(func() {
		connLogger.setEnabled(false)
		connLogger.clear()
	})
}

// clientHello returns the bytes crypto/tls sends first for serverName.
func clientHello(t *testing.T, serverName string, alpn []string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: serverName, NextProtos: alpn, InsecureSkipVerify: true}) //nolint:gosec // test only
		_ = c.Handshake()
	}()
	var out bytes.Buffer
	buf := make([]byte, 4096)
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		n, err := b.Read(buf)
		out.Write(buf[:n])
		if _, ok, need := parseClientHelloSNI(out.Bytes()); ok || !need || err != nil {
			break
		}
	}
	b.Close()
	return out.Bytes()
}

func TestSniffTLSServerName(t *testing.T) {
	for _, name := range []string{"www.example.com", "a.b-c_d.test", strings.Repeat("x", 60) + ".example"} {
		hello := clientHello(t, name, []string{"h2", "http/1.1"})
		got, ok, need := parseClientHelloSNI(hello)
		if !ok || need || got != name {
			t.Fatalf("%s: got %q ok=%v need=%v", name, got, ok, need)
		}
		// Fed a byte at a time (TCP may split the ClientHello anywhere).
		lh := &connLogHandle{log: &connLog{next: 1}, seq: 1}
		lh.log.ring = make([]connLogEntry, connLogCapacity)
		lh.log.ring[1] = connLogEntry{Seq: 1}
		s := newSniffer(lh, 443)
		for i := range hello {
			s.feed(hello[i : i+1])
		}
		if e := lh.log.ring[1]; e.SNI != name {
			t.Fatalf("byte-wise sniff: %+v", e)
		}
	}
}

func TestSniffTLSSplitAcrossRecords(t *testing.T) {
	hello := clientHello(t, "split.example", nil)
	body := hello[5:] // one record; re-frame its payload as two records
	half := len(body) / 2
	frame := func(p []byte) []byte {
		return append([]byte{0x16, 0x03, 0x01, byte(len(p) >> 8), byte(len(p))}, p...)
	}
	twoRecords := append(frame(body[:half]), frame(body[half:])...)
	if got, ok, _ := parseClientHelloSNI(twoRecords); !ok || got != "split.example" {
		t.Fatalf("got %q ok=%v", got, ok)
	}
	if _, _, need := parseClientHelloSNI(twoRecords[:len(twoRecords)-3]); !need {
		t.Fatal("truncated hello should ask for more bytes")
	}
}

func TestSniffWithoutServerName(t *testing.T) {
	hello := clientHello(t, "", nil) // IP-literal style: no SNI extension
	if _, ok, need := parseClientHelloSNI(hello); ok || need {
		t.Fatalf("ok=%v need=%v", ok, need)
	}
}

func TestSniffHTTPRequestURL(t *testing.T) {
	cases := []struct {
		in   string
		port int
		want string
	}{
		{"GET /a?b=1 HTTP/1.1\r\nHost: web.test\r\nUser-Agent: x\r\n\r\n", 80, "GET http://web.test/a?b=1"},
		{"POST /up HTTP/1.1\r\nhost: web.test\r\n\r\n", 8080, "POST http://web.test:8080/up"},
		{"GET http://abs.test/p HTTP/1.1\r\nHost: abs.test\r\n\r\n", 80, "GET http://abs.test/p"},
	}
	for _, c := range cases {
		got, ok, need := parseHTTPRequestURL([]byte(c.in), c.port)
		if !ok || need || got != c.want {
			t.Fatalf("%q: got %q ok=%v need=%v", c.in, got, ok, need)
		}
	}
	if _, _, need := parseHTTPRequestURL([]byte("GE"), 80); !need {
		t.Fatal("partial method should ask for more")
	}
	if _, _, need := parseHTTPRequestURL([]byte("GET / HTTP/1.1\r\nHost: x"), 80); !need {
		t.Fatal("partial headers should ask for more")
	}
	for _, bad := range []string{"GET / HTTP/1.1\r\n\r\n", "GET / FOO\r\nHost: a\r\n\r\n", "GET / HTTP/1.1\r\nHost: a b\r\n\r\n", "SSH-2.0-x\r\n"} {
		if _, ok, _ := parseHTTPRequestURL([]byte(bad), 80); ok {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestSniffNeverPanics(t *testing.T) {
	hello := clientHello(t, "fuzz.example", []string{"h2"})
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 20000; i++ {
		var b []byte
		switch i % 3 {
		case 0:
			b = make([]byte, rng.Intn(600))
			rng.Read(b)
			if len(b) > 0 {
				b[0] = 0x16
			}
		case 1:
			b = append([]byte(nil), hello[:rng.Intn(len(hello)+1)]...)
		default:
			b = append([]byte(nil), hello...)
			for j := 0; j < 1+rng.Intn(8); j++ {
				b[rng.Intn(len(b))] = byte(rng.Intn(256))
			}
		}
		_, _, _ = sniff(b, 443)
		_, _, _ = sniff(b, 80)
	}
}

func TestConnLogRing(t *testing.T) {
	enableConnLog(t)
	var hs []*connLogHandle
	for i := 0; i < connLogCapacity+10; i++ {
		hs = append(hs, connLogger.begin(connSrcApp, "h", i))
	}
	entries, last := connLogger.since(0)
	if len(entries) != connLogCapacity || entries[0].Port != 10 || last != hs[len(hs)-1].seq {
		t.Fatalf("len %d first %+v last %d", len(entries), entries[0], last)
	}
	// Updating an entry that fell out of the ring is a no-op.
	hs[0].finish(errors.New("late"))
	// Updates land on live entries.
	h := hs[len(hs)-1]
	h.up.Add(5)
	h.finish(nil)
	entries, _ = connLogger.since(last - 1)
	if len(entries) != 1 || entries[0].Open || entries[0].Up != 5 {
		t.Fatalf("%+v", entries)
	}
	if connLogger.size() != connLogCapacity {
		t.Fatalf("size %d", connLogger.size())
	}
	if e, _ := connLogger.since(^uint64(0)); len(e) != 0 {
		t.Fatal("since(max) returned entries")
	}
	if e, _ := connLogger.since(last); len(e) != 0 {
		t.Fatal("since(last) returned entries")
	}
	connLogger.clear()
	if e, _ := connLogger.since(0); len(e) != 0 || connLogger.size() != 0 {
		t.Fatal("clear kept entries")
	}
	connLogger.setEnabled(false)
	if connLogger.begin(connSrcApp, "x", 1) != nil {
		t.Fatal("disabled log returned a handle")
	}
	var nilHandle *connLogHandle
	nilHandle.dialed(nil)
	nilHandle.setDetail("a", "b", 1)
	nilHandle.finish(nil)
}
