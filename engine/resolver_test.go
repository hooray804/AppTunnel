package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// startLoopbackDNS runs fakeDNS on host loopback (UDP and TCP on one port)
// and returns a resolver whose dialers ignore the configured server address
// and go there instead.
func startLoopbackDNS(t *testing.T, local []netip.Addr) (*fakeDNS, *dnsResolver) {
	t.Helper()
	d := &fakeDNS{
		records:   map[string]netip.Addr{"a.test.": netip.MustParseAddr("192.0.2.10"), "big.test.": netip.MustParseAddr("192.0.2.11")},
		nx:        map[string]bool{"nx.test.": true},
		dropFirst: map[string]int{},
		truncate:  map[string]bool{},
	}
	var pc net.PacketConn
	var ln net.Listener
	for i := 0; ; i++ {
		var err error
		pc, err = net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ln, err = net.Listen("tcp4", pc.LocalAddr().String())
		if err == nil {
			break
		}
		_ = pc.Close()
		if i > 20 {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = pc.Close(); _ = ln.Close() })
	go d.serve(pc)
	go d.serveTCP(ln)
	addr := pc.LocalAddr().String()
	var nd net.Dialer
	r := newDNSResolver([]netip.Addr{netip.MustParseAddr("10.0.0.53"), netip.MustParseAddr("10.0.0.54")}, local,
		func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
			return nd.DialContext(ctx, "udp4", addr)
		},
		func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
			return nd.DialContext(ctx, "tcp4", addr)
		})
	return d, r
}

var v4Only = []netip.Addr{netip.MustParseAddr("10.0.0.2")}

func TestResolverCachesAnswers(t *testing.T) {
	d, r := startLoopbackDNS(t, v4Only)
	for i := 0; i < 5; i++ {
		addrs, err := r.lookup(context.Background(), "A.test.")
		if err != nil || len(addrs) != 1 || addrs[0] != netip.MustParseAddr("192.0.2.10") {
			t.Fatalf("lookup %d: %v %v", i, addrs, err)
		}
	}
	if n := d.queries.Load(); n != 1 {
		t.Fatalf("expected 1 query on the wire, got %d", n)
	}
	if r.hits.Load() != 4 {
		t.Fatalf("expected 4 cache hits, got %d", r.hits.Load())
	}
}

func TestResolverRetransmitsLostQuery(t *testing.T) {
	d, r := startLoopbackDNS(t, v4Only)
	d.mu.Lock()
	d.dropFirst["a.test."] = 1
	d.mu.Unlock()
	start := time.Now()
	if _, err := r.lookup(context.Background(), "a.test"); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > 2500*time.Millisecond {
		t.Fatalf("one lost packet cost %v (netstack's resolver took 5 s)", el)
	}
	if d.aQueries.Load() != 2 {
		t.Fatalf("expected a retransmit, got %d A queries", d.aQueries.Load())
	}
}

func TestResolverNegativeCache(t *testing.T) {
	d, r := startLoopbackDNS(t, v4Only)
	for i := 0; i < 3; i++ {
		_, err := r.lookup(context.Background(), "nx.test")
		var de *net.DNSError
		if !errors.As(err, &de) || !de.IsNotFound {
			t.Fatalf("expected not-found, got %v", err)
		}
	}
	if d.queries.Load() != 1 {
		t.Fatalf("NXDOMAIN not cached: %d queries", d.queries.Load())
	}
	if r.notFound.Load() != 3 || r.failures.Load() != 0 {
		t.Fatalf("counters: notFound=%d failures=%d", r.notFound.Load(), r.failures.Load())
	}
}

func TestResolverDoesNotWaitForSlowAAAA(t *testing.T) {
	both := []netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("fd00::2")}
	d, r := startLoopbackDNS(t, both)
	d.mu.Lock()
	d.aaaaDelay = 3 * time.Second
	d.mu.Unlock()
	start := time.Now()
	addrs, err := r.lookup(context.Background(), "a.test")
	if err != nil || len(addrs) == 0 || !addrs[0].Is4() {
		t.Fatalf("got %v %v", addrs, err)
	}
	if el := time.Since(start); el > 1500*time.Millisecond {
		t.Fatalf("waited %v for AAAA after A answered", el)
	}
}

func TestResolverCoalescesConcurrentLookups(t *testing.T) {
	d, r := startLoopbackDNS(t, v4Only)
	d.mu.Lock()
	d.dropFirst["a.test."] = 1 // keep the first lookup in flight a while
	d.mu.Unlock()
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := r.lookup(context.Background(), "a.test"); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if n := d.aQueries.Load(); n != 2 {
		t.Fatalf("32 concurrent lookups sent %d A queries (want 2: one lost, one retransmit)", n)
	}
}

func TestResolverFallsBackToTCPWhenTruncated(t *testing.T) {
	d, r := startLoopbackDNS(t, v4Only)
	d.mu.Lock()
	d.truncate["big.test."] = true
	d.mu.Unlock()
	addrs, err := r.lookup(context.Background(), "big.test")
	if err != nil || len(addrs) != 1 {
		t.Fatalf("got %v %v", addrs, err)
	}
	if d.tcpQs.Load() != 1 {
		t.Fatalf("expected one TCP query, got %d", d.tcpQs.Load())
	}
}

func TestResolverTimeoutIsNotCached(t *testing.T) {
	d, r := startLoopbackDNS(t, v4Only)
	r.attempts = []time.Duration{100 * time.Millisecond, 100 * time.Millisecond}
	d.mu.Lock()
	d.silent = true
	d.mu.Unlock()
	_, err := r.lookup(context.Background(), "a.test")
	var de *net.DNSError
	if !errors.As(err, &de) || de.IsNotFound || !de.IsTimeout {
		t.Fatalf("expected a timeout DNSError, got %#v", err)
	}
	d.mu.Lock()
	d.silent = false
	d.mu.Unlock()
	if _, err := r.lookup(context.Background(), "a.test"); err != nil {
		t.Fatalf("failure was cached: %v", err)
	}
	if r.failures.Load() != 1 {
		t.Fatalf("failures=%d", r.failures.Load())
	}
}

func TestResolverCallerContextDoesNotPoisonOthers(t *testing.T) {
	d, r := startLoopbackDNS(t, v4Only)
	d.mu.Lock()
	d.dropFirst["a.test."] = 1
	d.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := r.lookup(ctx, "a.test"); err == nil {
		t.Fatal("expected the impatient caller to time out")
	}
	if _, err := r.lookup(context.Background(), "a.test"); err != nil {
		t.Fatalf("patient caller failed: %v", err)
	}
}

func TestResolverLiteralsAndInvalidNames(t *testing.T) {
	_, r := startLoopbackDNS(t, v4Only)
	for _, lit := range []string{"192.0.2.1", "[2001:db8::1]", "::ffff:192.0.2.1"} {
		addrs, err := r.lookup(context.Background(), lit)
		if err != nil || len(addrs) != 1 || addrs[0].Is4In6() {
			t.Fatalf("%s: %v %v", lit, addrs, err)
		}
	}
	for _, bad := range []string{"", ".", "a..b", "exa mple.com", string(make([]byte, 300))} {
		if _, err := r.lookup(context.Background(), bad); err == nil {
			t.Fatalf("%q resolved", bad)
		}
	}
}

func TestParseDNSResponseRejectsMismatches(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("a.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	build := func(id uint16, name string, typ dnsmessage.Type) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true})
		_ = b.StartQuestions()
		_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET})
		_ = b.StartAnswers()
		_ = b.AResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: 5},
			dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}})
		out, _ := b.Finish()
		return out
	}
	if _, _, _, _, ok, _ := parseDNSResponse(build(2, "a.test.", dnsmessage.TypeA), 1, q); ok {
		t.Fatal("accepted wrong ID")
	}
	if _, _, _, _, ok, _ := parseDNSResponse(build(1, "evil.test.", dnsmessage.TypeA), 1, q); ok {
		t.Fatal("accepted wrong name")
	}
	if _, _, _, _, ok, _ := parseDNSResponse(build(1, "a.test.", dnsmessage.TypeAAAA), 1, q); ok {
		t.Fatal("accepted wrong type")
	}
	addrs, ttl, _, _, ok, err := parseDNSResponse(build(1, "A.TEST.", dnsmessage.TypeA), 1, q)
	if !ok || err != nil || len(addrs) != 1 || ttl != 5*time.Second {
		t.Fatalf("valid answer rejected: %v %v %v %v", addrs, ttl, ok, err)
	}
	if _, _, _, _, ok, _ := parseDNSResponse([]byte{1, 2, 3}, 1, q); ok {
		t.Fatal("accepted garbage")
	}
}

func TestRaceDialFallsBackToSecondAddress(t *testing.T) {
	dead := netip.MustParseAddr("192.0.2.1")
	refused := netip.MustParseAddr("192.0.2.2")
	good := netip.MustParseAddr("192.0.2.3")
	dial := func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
		switch ap.Addr() {
		case dead:
			<-ctx.Done()
			return nil, ctx.Err()
		case refused:
			return nil, errors.New("connection refused")
		}
		a, b := net.Pipe()
		go func() { <-ctx.Done(); _ = b.Close() }()
		return a, nil
	}
	// A refused first address moves on immediately.
	start := time.Now()
	c, err := raceDial(context.Background(), []netip.Addr{refused, good}, 443, dial)
	if err != nil || time.Since(start) > time.Second {
		t.Fatalf("refused→good: %v after %v", err, time.Since(start))
	}
	c.Close()
	// A silent first address costs only the stagger delay.
	start = time.Now()
	c, err = raceDial(context.Background(), []netip.Addr{dead, good}, 443, dial)
	el := time.Since(start)
	if err != nil || el < happyEyeballsDelay-100*time.Millisecond || el > happyEyeballsDelay+time.Second {
		t.Fatalf("dead→good: %v after %v", err, el)
	}
	c.Close()
	// All failing returns the first error, within the deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := raceDial(ctx, []netip.Addr{refused, refused, refused}, 443, dial); err == nil {
		t.Fatal("expected an error")
	}
}
