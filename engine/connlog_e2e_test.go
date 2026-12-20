package main

import (
	"io"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

func findEntry(t *testing.T, pred func(connLogEntry) bool) connLogEntry {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		entries, _ := connLogger.since(0)
		for _, e := range entries {
			if pred(e) {
				return e
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	entries, _ := connLogger.since(0)
	t.Fatalf("no matching log entry in %+v", entries)
	return connLogEntry{}
}

func TestE2EConnectionLogOverRealWireGuard(t *testing.T) {
	tun, _ := startE2ETunnel(t)
	enableConnLog(t)

	// App connection with a plain HTTP request: host, URL and byte counts.
	c, rep := socksConnectDomain(t, tun.Port(), "web.test", 80)
	if rep != socksRepSuccess {
		t.Fatalf("CONNECT = %#x", rep)
	}
	_, _ = io.WriteString(c, "GET /logged?x=1 HTTP/1.1\r\nHost: web.test\r\nConnection: close\r\n\r\n")
	_, _ = io.ReadAll(c)
	c.Close()
	e := findEntry(t, func(e connLogEntry) bool { return e.Host == "web.test" && !e.Open })
	if e.Src != connSrcApp || e.Port != 80 || e.URL != "GET http://web.test/logged?x=1" || e.Up == 0 || e.Down == 0 || e.Err != "" {
		t.Fatalf("app entry: %+v", e)
	}

	// Failed lookup.
	c, _ = socksConnectDomain(t, tun.Port(), "nx.test", 443)
	c.Close()
	e = findEntry(t, func(e connLogEntry) bool { return e.Host == "nx.test" })
	if e.Open || e.Err != "dns: not found" {
		t.Fatalf("nx entry: %+v", e)
	}

	// Redirected socket: destination IP, with the TLS server name sniffed.
	svc := &redirectService{table: newRedirectTable(),
		tunnel: func(time.Duration) *Tunnel { return tun }, waitTimeout: time.Second}
	redir, err := startAuxServer("tcp4", "127.0.0.1", svc.handleRedirect)
	if err != nil {
		t.Fatal(err)
	}
	defer redir.Close()
	rc, err := dialRegistered(t, redir.port, func(src int) {
		svc.table.register(redirectKey{port: uint16(src)}, netip.AddrPortFrom(peerAddr, 7))
	})
	if err != nil {
		t.Fatal(err)
	}
	hello := clientHello(t, "sni.example", nil)
	_ = rc.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = rc.Write(hello)
	_, _ = io.ReadFull(rc, make([]byte, len(hello))) // echo server
	rc.Close()
	e = findEntry(t, func(e connLogEntry) bool { return e.Src == connSrcSocket && !e.Open })
	if e.Host != peerAddr.String() || e.Port != 7 || e.SNI != "sni.example" {
		t.Fatalf("socket entry: %+v", e)
	}

	// Media proxy request: full URL and HTTP status.
	table := newMediaTable()
	var port int
	mp := &mediaProxy{table: table, port: func() int { return port },
		tunnel: func(time.Duration) *Tunnel { return tun }, wait: time.Second}
	ms, err := startAuxServer("tcp4", "127.0.0.1", newMediaServer(mp).handle)
	if err != nil {
		t.Fatal(err)
	}
	defer ms.Close()
	port = ms.port
	u, _ := parseURLForTest("http://web.test/seg1.ts")
	id, _ := table.register(u, nil)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Get(mediaLocalURL(port, id, u))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	e = findEntry(t, func(e connLogEntry) bool { return e.Src == connSrcMedia && !e.Open })
	if e.URL != "GET http://web.test/seg1.ts" || e.Status != 200 || e.Down == 0 || e.Host != "web.test" || e.Port != 80 {
		t.Fatalf("media entry: %+v", e)
	}

	// Nothing is recorded while the log is off.
	connLogger.setEnabled(false)
	before, _ := connLogger.since(0)
	c, _ = socksConnectDomain(t, tun.Port(), "web.test", 80)
	c.Close()
	time.Sleep(100 * time.Millisecond)
	if after, _ := connLogger.since(0); len(after) != len(before) {
		t.Fatal("entries recorded while disabled")
	}
}
