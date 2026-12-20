package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsResolver resolves hostnames through the tunnel's DNS servers.
//
// It replaces netstack's resolver for proxied connections, which has no
// cache (every connection re-resolved its host through the tunnel), sends a
// single UDP query and waits 5 s for it (one lost packet stalled a
// connection for 5 s, enough on a lossy link to blow the dial deadline), and
// waits for both A and AAAA even after A answered. This one caches answers by
// TTL, retransmits quickly across servers, coalesces concurrent lookups of
// the same name, and stops waiting for AAAA shortly after A succeeds.
type dnsResolver struct {
	servers []netip.Addr
	hasV4   bool
	hasV6   bool

	dialUDP func(ctx context.Context, server netip.AddrPort) (net.Conn, error)
	dialTCP func(ctx context.Context, server netip.AddrPort) (net.Conn, error)

	// Retransmission schedule: per-attempt wait, servers rotated.
	attempts []time.Duration
	// After A succeeds, how long to keep waiting for AAAA.
	aaaaGrace time.Duration

	mu       sync.Mutex
	cache    map[string]dnsCacheEntry
	inflight map[string]*dnsCall

	lookups  atomic.Int64
	hits     atomic.Int64
	notFound atomic.Int64 // NXDOMAIN/NODATA answers returned (cached included)
	failures atomic.Int64 // timeouts and server failures
}

type dnsCacheEntry struct {
	addrs   []netip.Addr
	nx      bool
	expires time.Time
}

type dnsCall struct {
	done  chan struct{}
	addrs []netip.Addr
	err   error
}

const (
	dnsMinTTL         = 30 * time.Second
	dnsMaxTTL         = 10 * time.Minute
	dnsNegativeTTL    = 30 * time.Second
	dnsMaxNegativeTTL = 2 * time.Minute
	dnsCacheLimit     = 4096
	dnsLookupBudget   = 8 * time.Second
)

var defaultDNSAttempts = []time.Duration{
	700 * time.Millisecond, 1000 * time.Millisecond, 1500 * time.Millisecond, 2500 * time.Millisecond,
}

func newDNSResolver(servers, localAddrs []netip.Addr,
	dialUDP, dialTCP func(ctx context.Context, server netip.AddrPort) (net.Conn, error)) *dnsResolver {
	r := &dnsResolver{
		dialUDP:   dialUDP,
		dialTCP:   dialTCP,
		attempts:  defaultDNSAttempts,
		aaaaGrace: 150 * time.Millisecond,
		cache:     make(map[string]dnsCacheEntry),
		inflight:  make(map[string]*dnsCall),
	}
	for _, a := range localAddrs {
		if a.Is4() {
			r.hasV4 = true
		} else {
			r.hasV6 = true
		}
	}
	// Prefer servers reachable over the tunnel's own address families.
	var usable, other []netip.Addr
	for _, s := range servers {
		if (s.Is4() && r.hasV4) || (s.Is6() && r.hasV6) {
			usable = append(usable, s)
		} else {
			other = append(other, s)
		}
	}
	r.servers = append(usable, other...)
	return r
}

func dnsNotFoundError(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// normalizeHost lowercases and strips one trailing dot; ok=false if the
// name is not a plausible DNS name.
func normalizeHost(host string) (string, bool) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "" || len(h) > 253 {
		return "", false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", false
			}
		}
	}
	return h, true
}

// lookup returns the addresses for host, IPv4 first.
func (r *dnsResolver) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	name, ok := normalizeHost(host)
	if !ok {
		return nil, dnsNotFoundError(host)
	}
	r.lookups.Add(1)

	now := time.Now()
	r.mu.Lock()
	if e, ok := r.cache[name]; ok && now.Before(e.expires) {
		r.mu.Unlock()
		r.hits.Add(1)
		if e.nx {
			// Counted per answer, cached or not, so the diagnostics'
			// not-found total matches the proxy's DNS error count.
			r.notFound.Add(1)
			return nil, dnsNotFoundError(host)
		}
		return e.addrs, nil
	}
	call := r.inflight[name]
	if call == nil {
		call = &dnsCall{done: make(chan struct{})}
		r.inflight[name] = call
		// Detached from the caller's context so one impatient caller does
		// not fail everyone waiting on the same name.
		go r.run(name, call)
	}
	r.mu.Unlock()

	select {
	case <-call.done:
		return call.addrs, call.err
	case <-ctx.Done():
		return nil, &net.DNSError{Err: "lookup timed out", Name: host, IsTimeout: true}
	}
}

func (r *dnsResolver) run(name string, call *dnsCall) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupBudget)
	defer cancel()
	addrs, ttl, nx, err := r.resolve(ctx, name)

	r.mu.Lock()
	delete(r.inflight, name)
	switch {
	case err == nil && len(addrs) > 0:
		r.store(name, dnsCacheEntry{addrs: addrs, expires: time.Now().Add(ttl)})
	case nx:
		r.store(name, dnsCacheEntry{nx: true, expires: time.Now().Add(ttl)})
	}
	r.mu.Unlock()

	switch {
	case err == nil && len(addrs) > 0:
		call.addrs = addrs
	case nx || err == nil:
		r.notFound.Add(1)
		call.err = dnsNotFoundError(name)
	default:
		r.failures.Add(1)
		var de *net.DNSError
		if errors.As(err, &de) {
			call.err = de
		} else {
			call.err = &net.DNSError{Err: err.Error(), Name: name, IsTimeout: isTimeoutErr(err), IsTemporary: true}
		}
	}
	close(call.done)
}

// store caches an entry; caller holds r.mu.
func (r *dnsResolver) store(name string, e dnsCacheEntry) {
	if len(r.cache) >= dnsCacheLimit {
		now := time.Now()
		for k, v := range r.cache {
			if now.After(v.expires) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= dnsCacheLimit {
			r.cache = make(map[string]dnsCacheEntry)
		}
	}
	r.cache[name] = e
}

// flush drops cached answers (e.g. after a network change).
func (r *dnsResolver) flush() {
	r.mu.Lock()
	r.cache = make(map[string]dnsCacheEntry)
	r.mu.Unlock()
}

type dnsAnswer struct {
	qtype dnsmessage.Type
	addrs []netip.Addr
	ttl   time.Duration
	nx    bool
	err   error
}

// resolve queries A and AAAA (as the tunnel's address families allow) in
// parallel and returns IPv4 addresses first.
func (r *dnsResolver) resolve(ctx context.Context, name string) ([]netip.Addr, time.Duration, bool, error) {
	if len(r.servers) == 0 {
		return nil, 0, false, errors.New("no DNS servers configured")
	}
	types := []dnsmessage.Type{}
	if r.hasV4 || !r.hasV6 {
		types = append(types, dnsmessage.TypeA)
	}
	if r.hasV6 {
		types = append(types, dnsmessage.TypeAAAA)
	}
	results := make(chan dnsAnswer, len(types))
	for _, qt := range types {
		go func(qt dnsmessage.Type) {
			addrs, ttl, nx, err := r.query(ctx, name, qt)
			results <- dnsAnswer{qtype: qt, addrs: addrs, ttl: ttl, nx: nx, err: err}
		}(qt)
	}

	var v4, v6 []netip.Addr
	ttl := dnsMaxTTL
	nxCount := 0
	var firstErr error
	var grace <-chan time.Time
	pending := len(types)
	for pending > 0 {
		select {
		case a := <-results:
			pending--
			switch {
			case a.err != nil:
				if firstErr == nil {
					firstErr = a.err
				}
			case a.nx:
				nxCount++
				ttl = min(ttl, a.ttl)
			default:
				if len(a.addrs) > 0 {
					ttl = min(ttl, a.ttl)
				}
				if a.qtype == dnsmessage.TypeA {
					v4 = a.addrs
					if len(v4) > 0 && pending > 0 {
						grace = time.After(r.aaaaGrace)
					}
				} else {
					v6 = a.addrs
				}
			}
		case <-grace:
			pending = 0 // A answered; do not hold the connection for AAAA
		case <-ctx.Done():
			pending = 0
			if firstErr == nil && len(v4) == 0 && len(v6) == 0 {
				firstErr = ctx.Err()
			}
		}
	}

	addrs := append(append([]netip.Addr(nil), v4...), v6...)
	if len(addrs) > 0 {
		return addrs, clampDuration(ttl, dnsMinTTL, dnsMaxTTL), false, nil
	}
	if nxCount > 0 && firstErr == nil {
		return nil, clampDuration(ttl, 10*time.Second, dnsMaxNegativeTTL), true, nil
	}
	if firstErr != nil {
		return nil, 0, false, firstErr
	}
	// NOERROR without addresses (NODATA): treat as not found, briefly.
	return nil, dnsNegativeTTL, true, nil
}

func clampDuration(d, lo, hi time.Duration) time.Duration {
	return max(lo, min(d, hi))
}

var errDNSServerFailure = errors.New("DNS server failure")

// query asks for one record type, retransmitting over UDP across servers on
// the attempt schedule, and falls back to TCP for truncated answers.
func (r *dnsResolver) query(ctx context.Context, name string, qtype dnsmessage.Type) ([]netip.Addr, time.Duration, bool, error) {
	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, 0, true, nil
	}
	q := dnsmessage.Question{Name: qname, Type: qtype, Class: dnsmessage.ClassINET}
	var lastErr error
	for i, wait := range r.attempts {
		if ctx.Err() != nil {
			break
		}
		server := netip.AddrPortFrom(r.servers[i%len(r.servers)], 53)
		addrs, ttl, nx, truncated, err := r.exchangeUDP(ctx, server, q, wait)
		if err == nil && truncated && r.dialTCP != nil {
			addrs, ttl, nx, err = r.exchangeTCP(ctx, server, q)
		}
		if err == nil {
			return addrs, ttl, nx, nil
		}
		lastErr = err
		if !isTimeoutErr(err) && !errors.Is(err, errDNSServerFailure) {
			// A local failure (socket error): brief pause, then next attempt.
			select {
			case <-time.After(50 * time.Millisecond):
			case <-ctx.Done():
			}
		}
	}
	if lastErr == nil {
		lastErr = ctx.Err()
	}
	return nil, 0, false, lastErr
}

func newDNSQuery(q dnsmessage.Question) (uint16, []byte, error) {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return 0, nil, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	b := dnsmessage.NewBuilder(make([]byte, 2, 512), dnsmessage.Header{ID: id, RecursionDesired: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return 0, nil, err
	}
	if err := b.Question(q); err != nil {
		return 0, nil, err
	}
	msg, err := b.Finish()
	if err != nil {
		return 0, nil, err
	}
	// msg carries a 2-byte length prefix for TCP; UDP uses msg[2:].
	binary.BigEndian.PutUint16(msg[:2], uint16(len(msg)-2))
	return id, msg, nil
}

func (r *dnsResolver) exchangeUDP(ctx context.Context, server netip.AddrPort, q dnsmessage.Question, wait time.Duration) (
	addrs []netip.Addr, ttl time.Duration, nx, truncated bool, err error) {
	id, msg, err := newDNSQuery(q)
	if err != nil {
		return nil, 0, false, false, err
	}
	actx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	c, err := r.dialUDP(actx, server)
	if err != nil {
		return nil, 0, false, false, err
	}
	defer c.Close()
	if d, ok := actx.Deadline(); ok {
		_ = c.SetDeadline(d)
	}
	if _, err := c.Write(msg[2:]); err != nil {
		return nil, 0, false, false, err
	}
	buf := make([]byte, 1500)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, 0, false, false, err
		}
		addrs, ttl, nx, truncated, ok, perr := parseDNSResponse(buf[:n], id, q)
		if !ok {
			continue // stray or spoofed packet: keep waiting
		}
		return addrs, ttl, nx, truncated, perr
	}
}

func (r *dnsResolver) exchangeTCP(ctx context.Context, server netip.AddrPort, q dnsmessage.Question) (
	[]netip.Addr, time.Duration, bool, error) {
	id, msg, err := newDNSQuery(q)
	if err != nil {
		return nil, 0, false, err
	}
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c, err := r.dialTCP(tctx, server)
	if err != nil {
		return nil, 0, false, err
	}
	defer c.Close()
	if d, ok := tctx.Deadline(); ok {
		_ = c.SetDeadline(d)
	}
	if _, err := c.Write(msg); err != nil {
		return nil, 0, false, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return nil, 0, false, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, 0, false, err
	}
	addrs, ttl, nx, _, ok, perr := parseDNSResponse(resp, id, q)
	if !ok {
		return nil, 0, false, errors.New("mismatched DNS response")
	}
	return addrs, ttl, nx, perr
}

// parseDNSResponse validates a response against the query (ID, question)
// and extracts addresses of the queried type. ok=false means the packet is
// not an answer to this query.
func parseDNSResponse(b []byte, id uint16, q dnsmessage.Question) (
	addrs []netip.Addr, ttl time.Duration, nx, truncated, ok bool, err error) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil || !h.Response || h.ID != id {
		return nil, 0, false, false, false, nil
	}
	rq, err := p.Question()
	if err != nil || rq.Type != q.Type || rq.Class != q.Class ||
		!strings.EqualFold(rq.Name.String(), q.Name.String()) {
		return nil, 0, false, false, false, nil
	}
	_ = p.SkipAllQuestions()
	if h.Truncated {
		return nil, 0, false, true, true, nil
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return nil, negativeTTL(&p), true, false, true, nil
	default:
		return nil, 0, false, false, true, errDNSServerFailure
	}
	minTTL := uint32(1<<32 - 1)
	for {
		ah, err := p.AnswerHeader()
		if err != nil {
			break
		}
		switch {
		case ah.Type == dnsmessage.TypeA && q.Type == dnsmessage.TypeA:
			a, err := p.AResource()
			if err != nil {
				return nil, 0, false, false, true, err
			}
			addrs = append(addrs, netip.AddrFrom4(a.A))
			minTTL = min(minTTL, ah.TTL)
		case ah.Type == dnsmessage.TypeAAAA && q.Type == dnsmessage.TypeAAAA:
			a, err := p.AAAAResource()
			if err != nil {
				return nil, 0, false, false, true, err
			}
			addrs = append(addrs, netip.AddrFrom16(a.AAAA).Unmap())
			minTTL = min(minTTL, ah.TTL)
		default:
			_ = p.SkipAnswer() // CNAME chain etc.
		}
	}
	if len(addrs) == 0 {
		return nil, negativeTTL(&p), false, false, true, nil
	}
	return addrs, time.Duration(minTTL) * time.Second, false, false, true, nil
}

// negativeTTL reads the SOA minimum from the authority section (RFC 2308).
func negativeTTL(p *dnsmessage.Parser) time.Duration {
	_ = p.SkipAllAnswers()
	for {
		ah, err := p.AuthorityHeader()
		if err != nil {
			return dnsNegativeTTL
		}
		if ah.Type == dnsmessage.TypeSOA {
			soa, err := p.SOAResource()
			if err != nil {
				return dnsNegativeTTL
			}
			return time.Duration(min(ah.TTL, soa.MinTTL)) * time.Second
		}
		_ = p.SkipAuthority()
	}
}

// statusFields reports resolver counters for ATN_GetStatus.
func (r *dnsResolver) statusFields(out map[string]any) {
	out["dnsLookups"] = r.lookups.Load()
	out["dnsCacheHits"] = r.hits.Load()
	out["dnsNotFound"] = r.notFound.Load()
	out["dnsFailures"] = r.failures.Load()
}
