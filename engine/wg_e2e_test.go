package main

// End-to-end tests over a real WireGuard data path: the client is the
// production Tunnel (NewTunnel), the peer is a second wireguard-go device on
// a userspace netstack, connected over loopback UDP with real Noise keys.
// The peer's netstack hosts an echo server, an HTTP origin and a scriptable
// DNS server, so proxying, in-tunnel DNS and rebinding are exercised exactly
// as on the device.

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

var (
	peerAddr   = netip.MustParseAddr("10.77.0.1")
	clientAddr = netip.MustParseAddr("10.77.0.2")
)

type wgKey struct{ priv, pub [32]byte }

func newWGKey(t *testing.T) wgKey {
	t.Helper()
	var k wgKey
	if _, err := rand.Read(k.priv[:]); err != nil {
		t.Fatal(err)
	}
	k.priv[0] &= 248
	k.priv[31] = (k.priv[31] & 127) | 64
	pub, err := curve25519.X25519(k.priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	copy(k.pub[:], pub)
	return k
}

// fakeDNS answers A queries from a table inside the peer's netstack.
type fakeDNS struct {
	mu        sync.Mutex
	records   map[string]netip.Addr // "name." -> IPv4
	nx        map[string]bool
	dropFirst map[string]int  // drop the first N A queries for a name
	aaaaDelay time.Duration   // delay before answering AAAA (empty NOERROR)
	truncate  map[string]bool // answer UDP with TC=1 (forces TCP)
	silent    bool            // drop every query
	queries   atomic.Int64
	aQueries  atomic.Int64
	tcpQs     atomic.Int64
}

func (d *fakeDNS) serve(pc net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		msg := append([]byte(nil), buf[:n]...)
		go func() {
			if out := d.respond(msg, false); out != nil {
				_, _ = pc.WriteTo(out, from)
			}
		}()
	}
}

// serveTCP answers length-prefixed queries (RFC 1035 4.2.2).
func (d *fakeDNS) serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var lb [2]byte
			if _, err := io.ReadFull(c, lb[:]); err != nil {
				return
			}
			msg := make([]byte, int(lb[0])<<8|int(lb[1]))
			if _, err := io.ReadFull(c, msg); err != nil {
				return
			}
			d.tcpQs.Add(1)
			out := d.respond(msg, true)
			if out == nil {
				return
			}
			_, _ = c.Write(append([]byte{byte(len(out) >> 8), byte(len(out))}, out...))
		}()
	}
}

func (d *fakeDNS) respond(msg []byte, tcp bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	d.queries.Add(1)
	name := strings.ToLower(q.Name.String())

	d.mu.Lock()
	ip, known := d.records[name]
	isNX := d.nx[name]
	drop := false
	if q.Type == dnsmessage.TypeA {
		d.aQueries.Add(1)
		if d.dropFirst[name] > 0 {
			d.dropFirst[name]--
			drop = true
		}
	}
	delay := d.aaaaDelay
	trunc := d.truncate[name] && !tcp
	if d.silent {
		drop = true
	}
	d.mu.Unlock()
	if drop {
		return nil
	}
	if q.Type == dnsmessage.TypeAAAA && delay > 0 {
		time.Sleep(delay)
	}

	rh := dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true}
	if trunc {
		rh.Truncated = true
		b := dnsmessage.NewBuilder(nil, rh)
		_ = b.StartQuestions()
		_ = b.Question(q)
		out, _ := b.Finish()
		return out
	}
	if isNX || (!known && q.Type == dnsmessage.TypeA) {
		rh.RCode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(nil, rh)
	b.EnableCompression()
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	if known && !isNX && q.Type == dnsmessage.TypeA {
		_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 300},
			dnsmessage.AResource{A: ip.As4()})
	}
	_ = b.StartAuthorities()
	if rh.RCode == dnsmessage.RCodeNameError {
		_ = b.SOAResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("test."), Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.test."), MBox: dnsmessage.MustNewName("h.test."),
				Serial: 1, Refresh: 60, Retry: 60, Expire: 60, MinTTL: 30})
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

type wgPeer struct {
	key  wgKey
	port int
	dev  *device.Device
	tnet *netstack.Net
	dns  *fakeDNS
}

func startWGPeer(t *testing.T, clientPub [32]byte) *wgPeer {
	t.Helper()
	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{peerAddr}, []netip.Addr{peerAddr}, 1420)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	key := newWGKey(t)
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(key.priv[:]), port, hex.EncodeToString(clientPub[:]), clientAddr)
	// Up first: netstack also brings the device up on its own goroutine, and
	// on hosts without IPv6 (where wireguard-go forgets the port it opened)
	// that could move a port set at the same moment to a random one.
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	if err := dev.IpcSet(uapi); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dev.Close)

	p := &wgPeer{key: key, port: port, dev: dev, tnet: tnet, dns: &fakeDNS{
		records:   map[string]netip.Addr{"echo.test.": peerAddr, "web.test.": peerAddr},
		nx:        map[string]bool{"nx.test.": true},
		dropFirst: map[string]int{},
		truncate:  map[string]bool{},
	}}

	echo, err := tnet.ListenTCP(&net.TCPAddr{IP: peerAddr.AsSlice(), Port: 7})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()

	web, err := tnet.ListenTCP(&net.TCPAddr{IP: peerAddr.AsSlice(), Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = web.Close() })
	go func() {
		_ = http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/live.m3u8":
				w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
				_, _ = io.WriteString(w, "#EXTM3U\n#EXTINF:4,\nchunk.ts\n")
			default:
				_, _ = io.WriteString(w, "hello from "+r.Host+r.URL.Path)
			}
		}))
	}()

	udp, err := tnet.ListenUDP(&net.UDPAddr{IP: peerAddr.AsSlice(), Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	go p.dns.serve(udp)
	dnsTCP, err := tnet.ListenTCP(&net.TCPAddr{IP: peerAddr.AsSlice(), Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dnsTCP.Close() })
	go p.dns.serveTCP(dnsTCP)
	return p
}

// startE2ETunnel brings up the production Tunnel against a fresh peer.
func startE2ETunnel(t *testing.T) (*Tunnel, *wgPeer) {
	t.Helper()
	client := newWGKey(t)
	peer := startWGPeer(t, client.pub)
	conf := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32
DNS = %s

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0
Endpoint = 127.0.0.1:%d
PersistentKeepalive = 25
`, base64.StdEncoding.EncodeToString(client.priv[:]), clientAddr, peerAddr,
		base64.StdEncoding.EncodeToString(peer.key.pub[:]), peer.port)
	cfg, err := ParseTunnelConfig(conf)
	if err != nil {
		t.Fatal(err)
	}
	tun, err := NewTunnel(cfg, "e2euser", "e2epass", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	tun.healthHook = nil // keep the package-level aux listeners out of it
	t.Cleanup(tun.Close)
	return tun, peer
}

func socksConnectDomain(t *testing.T, proxyPort int, host string, port int) (net.Conn, byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	r := make([]byte, 2)
	if _, err := io.ReadFull(c, r); err != nil || r[1] != 0x02 {
		t.Fatalf("method negotiation: %x %v", r, err)
	}
	auth := append([]byte{0x01, 7}, "e2euser"...)
	auth = append(append(auth, 7), "e2epass"...)
	_, _ = c.Write(auth)
	if _, err := io.ReadFull(c, r); err != nil || r[1] != 0x00 {
		t.Fatalf("auth: %x %v", r, err)
	}
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, host...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	_, _ = c.Write(req)
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("reply: %v", err)
	}
	return c, reply[1]
}

func TestE2ESOCKS5OverRealWireGuard(t *testing.T) {
	tun, peer := startE2ETunnel(t)

	c, rep := socksConnectDomain(t, tun.Port(), "echo.test", 7)
	defer c.Close()
	if rep != socksRepSuccess {
		t.Fatalf("SOCKS5 CONNECT echo.test:7 = %#x", rep)
	}
	msg := []byte(strings.Repeat("through-wireguard ", 4000)) // several MTUs
	go func() { _, _ = c.Write(msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != string(msg) {
		t.Fatalf("echo over WireGuard failed: %v", err)
	}

	st := tun.Status()
	if hs, ok := st["handshakeAgeSec"].(int64); !ok || hs < 0 {
		t.Fatalf("no WireGuard handshake recorded: %v", st)
	}
	if peer.dns.aQueries.Load() == 0 {
		t.Fatal("hostname was not resolved by the in-tunnel DNS server")
	}

	// NXDOMAIN maps to host unreachable, not a generic failure.
	c2, rep2 := socksConnectDomain(t, tun.Port(), "nx.test", 7)
	c2.Close()
	if rep2 != socksRepHostUnreachable {
		t.Fatalf("NXDOMAIN reply = %#x, want host unreachable", rep2)
	}
}

func TestE2EHTTPConnectAndRebindOverRealWireGuard(t *testing.T) {
	tun, _ := startE2ETunnel(t)

	connectOnce := func() string {
		c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(tun.Port())), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		cred := base64.StdEncoding.EncodeToString([]byte("e2euser:e2epass"))
		fmt.Fprintf(c, "CONNECT web.test:80 HTTP/1.1\r\nHost: web.test:80\r\nProxy-Authorization: Basic %s\r\n\r\n", cred)
		br := bufio.NewReader(c)
		status, _ := br.ReadString('\n')
		if !strings.Contains(status, " 200 ") {
			t.Fatalf("CONNECT status %q", status)
		}
		for {
			l, err := br.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
		}
		fmt.Fprintf(c, "GET /path HTTP/1.1\r\nHost: web.test\r\nConnection: close\r\n\r\n")
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	if got := connectOnce(); got != "hello from web.test/path" {
		t.Fatalf("HTTP over CONNECT: %q", got)
	}
	// Rebind (network change / foreground) must keep the tunnel usable.
	if err := tun.Rebind(); err != nil {
		t.Fatalf("Rebind: %v", err)
	}
	if got := connectOnce(); got != "hello from web.test/path" {
		t.Fatalf("after rebind: %q", got)
	}
}

func TestE2ERedirectAndMediaOverRealWireGuard(t *testing.T) {
	tun, _ := startE2ETunnel(t)

	// Transparent redirect: as if an app socket had connected to 10.77.0.1:7.
	svc := &redirectService{table: newRedirectTable(),
		tunnel: func(time.Duration) *Tunnel { return tun }, waitTimeout: time.Second}
	redir, err := startAuxServer("tcp4", "127.0.0.1", svc.handleRedirect)
	if err != nil {
		t.Fatal(err)
	}
	defer redir.Close()
	c, err := dialRegistered(t, redir.port, func(src int) {
		svc.table.register(redirectKey{port: uint16(src)}, netip.AddrPortFrom(peerAddr, 7))
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	_, _ = c.Write([]byte("redirected"))
	buf := make([]byte, 10)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "redirected" {
		t.Fatalf("redirect over WireGuard: %q %v", buf, err)
	}
	c.Close()

	// Media proxy: playlist fetched by hostname through the tunnel, rewritten.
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
	u, _ := parseURLForTest("http://web.test/live.m3u8")
	id, _ := table.register(u, nil)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Get(mediaLocalURL(port, id, u))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "http://127.0.0.1:"+strconv.Itoa(port)+"/m/"+id+"/") {
		t.Fatalf("media playlist over WireGuard: %d %q", resp.StatusCode, body)
	}
}

func parseURLForTest(raw string) (*url.URL, error) { return url.Parse(raw) }

func TestE2EDNSResilienceOverRealWireGuard(t *testing.T) {
	tun, peer := startE2ETunnel(t)
	peer.dns.mu.Lock()
	peer.dns.dropFirst["web.test."] = 1
	peer.dns.records["big.test."] = peerAddr
	peer.dns.truncate["big.test."] = true
	peer.dns.mu.Unlock()

	// One lost DNS packet costs one retransmit interval, not netstack's 5 s.
	start := time.Now()
	c, rep := socksConnectDomain(t, tun.Port(), "web.test", 80)
	c.Close()
	if rep != socksRepSuccess {
		t.Fatalf("CONNECT web.test = %#x", rep)
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("lost DNS packet cost %v", el)
	}

	// Repeat connections hit the cache instead of re-querying the tunnel.
	before := peer.dns.aQueries.Load()
	for i := 0; i < 5; i++ {
		c, rep := socksConnectDomain(t, tun.Port(), "web.test", 80)
		c.Close()
		if rep != socksRepSuccess {
			t.Fatalf("repeat CONNECT = %#x", rep)
		}
	}
	if n := peer.dns.aQueries.Load() - before; n != 0 {
		t.Fatalf("repeat connections sent %d DNS queries", n)
	}

	// Truncated answers fall back to DNS over TCP inside the tunnel.
	c, rep = socksConnectDomain(t, tun.Port(), "big.test", 80)
	c.Close()
	if rep != socksRepSuccess || peer.dns.tcpQs.Load() == 0 {
		t.Fatalf("truncated lookup: rep %#x, tcp queries %d", rep, peer.dns.tcpQs.Load())
	}

	// The diagnostics lookup goes through the same resolver.
	if n, _, err := tun.ResolveInTunnel("echo.test", 3*time.Second); err != nil || n != 1 {
		t.Fatalf("ResolveInTunnel: %d %v", n, err)
	}
	if _, _, err := tun.ResolveInTunnel("nx.test", 3*time.Second); err == nil {
		t.Fatal("nx.test resolved")
	}

	st := tun.Status()
	if st["dnsCacheHits"].(int64) < 5 || st["dnsNotFound"].(int64) < 1 || st["dnsFailures"].(int64) != 0 {
		t.Fatalf("resolver counters: %v", st)
	}
}
