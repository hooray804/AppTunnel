package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

var readerPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, 4096)
	},
}

type tunnelStats struct {
	totalConns  atomic.Int64
	activeConns atomic.Int64
	failedConns atomic.Int64
	dnsErrors   atomic.Int64
	socksConns  atomic.Int64
	httpConns   atomic.Int64
	authFail    atomic.Int64
	badReq      atomic.Int64
	txBytes     atomic.Int64
	rxBytes     atomic.Int64
	rebinds     atomic.Int64
	relistens   atomic.Int64
	redirConns  atomic.Int64
	webConns    atomic.Int64
	healed      atomic.Int64
	mediaReqs   atomic.Int64
}

type Tunnel struct {
	cfg      *TunnelConfig
	dev      *device.Device
	netStack *netstack.Net
	user     []byte
	pass     []byte
	port     int
	started  time.Time

	mu           sync.Mutex
	listener     net.Listener
	lastEndpoint netip.AddrPort
	conns        map[net.Conn]struct{}
	closed       atomic.Bool

	dialTimeout time.Duration
	// halfCloseIdle overrides halfCloseIdleTimeout in tests (0 = default).
	halfCloseIdle time.Duration
	// dial opens an upstream TCP connection inside the tunnel. It is the
	// netstack dialer in production and is swappable in tests.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// resolver answers hostname lookups through the tunnel (nil in tests
	// that inject dial).
	resolver *dnsResolver
	stats    tunnelStats

	// healthHook runs on every watchdog tick (aux listener checks).
	healthHook func()
}

func resolveEndpointAddr(host string, port int, timeout time.Duration) (netip.AddrPort, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, errors.New("could not resolve WireGuard endpoint hostname")
	}
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			return netip.AddrPortFrom(ip.Unmap(), uint16(port)), nil
		}
	}
	return netip.AddrPortFrom(ips[0], uint16(port)), nil
}

func NewTunnel(cfg *TunnelConfig, user, pass string, prebound net.Listener, fallbackPort int) (*Tunnel, error) {
	if len(user) == 0 || len(pass) == 0 || len(user) > 255 || len(pass) > 255 {
		return nil, errors.New("invalid local proxy credentials")
	}
	ep, err := resolveEndpointAddr(cfg.EndpointHost, cfg.EndpointPort, 10*time.Second)
	if err != nil {
		return nil, err
	}

	tunDev, netStack, err := netstack.CreateNetTUN(cfg.LocalAddrs, cfg.DNSServers, cfg.MTU)
	if err != nil {
		return nil, errors.New("failed to initialize userspace netstack")
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet(cfg.ToUAPI(ep)); err != nil {
		dev.Close()
		return nil, errors.New("failed to apply WireGuard UAPI configuration")
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, errors.New("failed to bring up WireGuard device")
	}

	ln := prebound
	if ln == nil {
		ln, err = net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(fallbackPort)))
		if err != nil {
			dev.Close()
			return nil, errors.New("failed to bind local loopback proxy")
		}
	}

	port := fallbackPort
	if ta, ok := ln.Addr().(*net.TCPAddr); ok {
		port = ta.Port
	}

	resolver := newNetstackResolver(netStack, cfg)
	dialAddr := func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
		c, err := netStack.DialContextTCPAddrPort(ctx, ap)
		if err != nil {
			return nil, err // never a typed-nil *gonet.TCPConn in an interface
		}
		return c, nil
	}

	t := &Tunnel{
		cfg:          cfg,
		dev:          dev,
		netStack:     netStack,
		user:         []byte(user),
		pass:         []byte(pass),
		port:         port,
		started:      time.Now(),
		listener:     ln,
		lastEndpoint: ep,
		conns:        make(map[net.Conn]struct{}),
		dialTimeout:  15 * time.Second,
		dial:         resolvingDialer(resolver, dialAddr),
		resolver:     resolver,
		healthHook:   auxHealthCheck,
	}
	go t.acceptLoop(ln)
	go t.watchdog(watchdogInterval)
	return t, nil
}

func (t *Tunnel) Port() int { return t.port }

func (t *Tunnel) Close() {
	if t.closed.Swap(true) {
		return
	}
	t.mu.Lock()
	if t.listener != nil {
		_ = t.listener.Close()
	}
	for c := range t.conns {
		_ = c.Close()
	}
	t.mu.Unlock()
	t.dev.Close()
}

func (t *Tunnel) verifyCredentials(u, p []byte) bool {
	return subtle.ConstantTimeCompare(u, t.user)&subtle.ConstantTimeCompare(p, t.pass) == 1
}

func (t *Tunnel) trackConn(c net.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed.Load() {
		return false
	}
	t.conns[c] = struct{}{}
	return true
}

func (t *Tunnel) untrackConn(c net.Conn) {
	t.mu.Lock()
	delete(t.conns, c)
	t.mu.Unlock()
}

// isTransientAcceptErr reports accept errors that do not mean the listening
// socket itself is dead (fd exhaustion, deadlines). Rebinding on these would
// needlessly release the loopback port. ECONNABORTED is deliberately absent:
// it is what iOS returns for sockets reclaimed while the app was suspended,
// and Go's poller already retries the benign per-connection variant itself.
func isTransientAcceptErr(err error) bool {
	if isTimeoutErr(err) {
		return true
	}
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM) ||
		errors.Is(err, syscall.EINTR)
}

// listenerLooksDead reports whether a probe dial failure means nothing is
// listening on the port any more. Other failures (fd exhaustion, a full
// backlog) must not trigger a rebind, which would release the port.
func listenerLooksDead(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET)
}

// probeLoopback dials a loopback listener and reports whether it is dead.
func probeLoopback(network, host string, port int) bool {
	c, err := net.DialTimeout(network, net.JoinHostPort(host, strconv.Itoa(port)), 250*time.Millisecond)
	if err != nil {
		return listenerLooksDead(err)
	}
	resetClose(c)
	return false
}

func (t *Tunnel) acceptLoop(ln net.Listener) {
	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if t.closed.Load() {
				return
			}
			if isTransientAcceptErr(err) {
				backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
				time.Sleep(backoff)
				continue
			}
			t.rebindListener(ln)
			return
		}
		backoff = 0
		if !t.trackConn(c) {
			_ = c.Close()
			return
		}
		go func(conn net.Conn) {
			defer t.untrackConn(conn)
			defer conn.Close()
			t.serveClient(conn)
		}(c)
	}
}

func (t *Tunnel) rebindListener(old net.Listener) {
	if t.port <= 0 {
		return
	}
	for attempt := 0; attempt < 20 && !t.closed.Load(); attempt++ {
		if t.tryRebindListener(old) {
			return
		}
		backoff := time.Duration(attempt+1) * 150 * time.Millisecond
		if backoff > 2*time.Second {
			backoff = 2 * time.Second
		}
		time.Sleep(backoff)
	}
}

// tryRebindListener makes one attempt and reports whether nothing is left to
// do (bound again, by this call or another, or the tunnel is closed).
func (t *Tunnel) tryRebindListener(old net.Listener) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.listener != old || t.closed.Load() {
		return true
	}
	_ = old.Close()
	ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(t.port)))
	if err != nil {
		return false
	}
	t.listener = ln
	t.stats.relistens.Add(1)
	go t.acceptLoop(ln)
	return true
}

func (t *Tunnel) refreshDynamicEndpoint() {
	if t.cfg == nil {
		return
	}
	if _, err := netip.ParseAddr(t.cfg.EndpointHost); err == nil {
		return
	}
	ep, err := resolveEndpointAddr(t.cfg.EndpointHost, t.cfg.EndpointPort, 4*time.Second)
	if err != nil {
		return
	}
	t.mu.Lock()
	changed := ep != t.lastEndpoint
	if changed {
		t.lastEndpoint = ep
	}
	t.mu.Unlock()
	if changed && !t.closed.Load() {
		uapi := fmt.Sprintf("public_key=%s\nendpoint=%s\n", t.cfg.PublicKeyHex, ep.String())
		_ = t.dev.IpcSet(uapi)
	}
}

func (t *Tunnel) Rebind() error {
	if t.closed.Load() {
		return net.ErrClosed
	}
	t.refreshDynamicEndpoint()
	err := t.dev.BindUpdate()
	if err == nil {
		t.stats.rebinds.Add(1)
	}
	t.checkListener()
	return err
}

// checkListener re-binds the main loopback listener if it stopped accepting.
// When iOS reclaims a suspended app's listening socket, Go's Accept keeps
// retrying ECONNABORTED internally and never returns an error, so the
// accept loop alone cannot notice; only a probe can.
func (t *Tunnel) checkListener() {
	if ln := t.deadListener(); ln != nil {
		t.rebindListener(ln)
	}
}

// ensureListener is checkListener for the main thread: one attempt, retries
// go on in the background.
func (t *Tunnel) ensureListener() {
	if ln := t.deadListener(); ln != nil && !t.tryRebindListener(ln) {
		go t.rebindListener(ln)
	}
}

// deadListener returns the main listener if it stopped accepting, else nil.
func (t *Tunnel) deadListener() net.Listener {
	if t.port <= 0 || t.closed.Load() {
		return nil
	}
	t.mu.Lock()
	ln := t.listener
	t.mu.Unlock()
	if !probeLoopback("tcp4", "127.0.0.1", t.port) {
		return nil
	}
	return ln
}

const (
	watchdogInterval = 5 * time.Second
	// WireGuard rejects a session 180 s after its handshake (REJECT_AFTER_TIME).
	staleHandshakeAfter = 180 * time.Second
	minHealInterval     = 30 * time.Second
)

type wgCounters struct {
	handshake time.Time // zero if none yet
	rx, tx    int64
}

func (t *Tunnel) readWGCounters() (wgCounters, bool) {
	ipc, err := t.dev.IpcGet()
	if err != nil {
		return wgCounters{}, false
	}
	var c wgCounters
	for _, line := range strings.Split(ipc, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		n, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "last_handshake_time_sec":
			if n > 0 {
				c.handshake = time.Unix(n, 0)
			}
		case "rx_bytes":
			c.rx = n
		case "tx_bytes":
			c.tx = n
		}
	}
	return c, true
}

// wgLooksStuck reports a data path that is wanted but never receives while
// the session is unusable: no handshake for longer than WireGuard tolerates
// (or none at all after the grace period). This is what a UDP socket
// reclaimed during suspension looks like: wireguard-go's receive loop has
// exited and only BindUpdate brings it back. "Wanted" is WireGuard sending
// (tx grows) or the app opening connections (dials > 0): wireguard-go counts
// only successful sends, so a dead socket whose sends fail never moves tx,
// and only connection attempts reveal that the tunnel is needed. An idle
// tunnel is left alone.
func wgLooksStuck(prev, cur wgCounters, dials int64, now, started time.Time) bool {
	if cur.rx != prev.rx || (cur.tx <= prev.tx && dials <= 0) {
		return false
	}
	if cur.handshake.IsZero() {
		return now.Sub(started) > 20*time.Second
	}
	return now.Sub(cur.handshake) > staleHandshakeAfter
}

// stallDetector notices, faster than the stale-handshake rule, a tunnel the
// app is actively trying to use that receives nothing: a connection attempt
// through a working tunnel gets an answer (SYN-ACK or RST) within a round
// trip, so dials that see no WireGuard rx at all for stallAfterDial, with no
// handshake in that time either, mean the data path is dead.
type stallDetector struct {
	lastRx      int64
	rxChangedAt time.Time
	lastDials   int64
	firstDialAt time.Time // first dial since rx last changed; zero if none
}

const stallAfterDial = 10 * time.Second

func (d *stallDetector) observe(cur wgCounters, dials int64, now time.Time) bool {
	if cur.rx != d.lastRx || d.rxChangedAt.IsZero() {
		d.lastRx, d.rxChangedAt, d.firstDialAt = cur.rx, now, time.Time{}
	}
	if dials > d.lastDials && d.firstDialAt.IsZero() {
		d.firstDialAt = now
	}
	d.lastDials = dials
	if d.firstDialAt.IsZero() || now.Sub(d.firstDialAt) < stallAfterDial {
		return false
	}
	if !cur.handshake.IsZero() && now.Sub(cur.handshake) < stallAfterDial {
		return false // the peer answered a handshake just now
	}
	return true
}

// reset starts a new observation window (after a heal).
func (d *stallDetector) reset(now time.Time) {
	d.rxChangedAt, d.firstDialAt = now, time.Time{}
}

// watchdog keeps the tunnel usable without user action: it re-binds dead
// loopback listeners and a stuck WireGuard socket. Goroutines are frozen
// while the app is suspended, so this runs within one interval of resuming.
func (t *Tunnel) watchdog(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	prev, _ := t.readWGCounters()
	prevDials := t.stats.totalConns.Load()
	stall := stallDetector{lastRx: prev.rx, rxChangedAt: time.Now(), lastDials: prevDials}
	var lastHeal time.Time
	for range ticker.C {
		if t.closed.Load() {
			return
		}
		t.checkListener()
		if t.healthHook != nil {
			t.healthHook()
		}
		cur, ok := t.readWGCounters()
		if !ok {
			continue
		}
		now := time.Now()
		dials := t.stats.totalConns.Load()
		stalled := stall.observe(cur, dials, now)
		stuck := wgLooksStuck(prev, cur, dials-prevDials, now, t.started)
		if (stalled || stuck) && now.Sub(lastHeal) > minHealInterval {
			lastHeal = now
			stall.reset(now)
			t.refreshDynamicEndpoint()
			if t.dev.BindUpdate() == nil {
				t.stats.rebinds.Add(1)
				t.stats.healed.Add(1)
			}
		}
		prev, prevDials = cur, dials
	}
}

func (t *Tunnel) serveClient(c net.Conn) {
	t.serveProxyClient(c, true)
}

// serveTracked runs fn for an aux-listener connection with the same
// lifetime tracking as the main accept loop.
func (t *Tunnel) serveTracked(c net.Conn, fn func(net.Conn)) {
	if !t.trackConn(c) {
		resetClose(c)
		return
	}
	defer t.untrackConn(c)
	defer c.Close()
	fn(c)
}

// serveWebKitClient serves the credential-less listener used only by
// WKWebView (see capi.go for why it exists).
func (t *Tunnel) serveWebKitClient(c net.Conn) {
	t.serveTracked(c, func(c net.Conn) { t.serveProxyClient(c, false) })
}

// serveRedirect relays a socket that the host app's connect() was
// transparently redirected to us from; dst is the address it asked for.
func (t *Tunnel) serveRedirect(c net.Conn, dst netip.AddrPort) {
	t.stats.redirConns.Add(1)
	t.serveTracked(c, func(c net.Conn) {
		upstream, lh, err := t.dialLogged(connSrcSocket, dst.Addr().String(), int(dst.Port()))
		if err != nil {
			resetClose(c)
			return
		}
		br := readerPool.Get().(*bufio.Reader)
		br.Reset(c)
		defer func() {
			br.Reset(nil)
			readerPool.Put(br)
		}()
		t.relay(c, br, upstream, lh, int(dst.Port()))
	})
}

// resetClose closes c with an RST so the peer fails immediately.
func resetClose(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

func (t *Tunnel) serveProxyClient(c net.Conn, requireAuth bool) {
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	br := readerPool.Get().(*bufio.Reader)
	br.Reset(c)
	defer func() {
		br.Reset(nil)
		readerPool.Put(br)
	}()

	peek, err := br.Peek(1)
	if err != nil {
		return // includes health-check probes, which reset immediately
	}
	if !requireAuth {
		t.stats.webConns.Add(1)
	}
	switch {
	case peek[0] == 0x05:
		t.handleSOCKS5(c, br, requireAuth)
	case peek[0] >= 'A' && peek[0] <= 'Z':
		t.handleHTTPConnect(c, br, requireAuth)
	default:
		t.stats.badReq.Add(1)
	}
}

func (t *Tunnel) dialTunnel(host string, port int) (net.Conn, error) {
	address := net.JoinHostPort(host, strconv.Itoa(port))
	if lanBypass.Load() && isAttachedLAN(host) {
		// Not counted: the watchdog would take local traffic without any
		// WireGuard answer for a dead tunnel and keep re-binding it.
		if c, err := dialLAN(address); err == nil {
			return c, nil
		}
		// Nobody there. A network behind the server can use the same range
		// as this Wi-Fi (many home routers share a default).
	}
	ctx, cancel := context.WithTimeout(context.Background(), t.dialTimeout)
	defer cancel()
	return t.dialCounted(ctx, address)
}

// dialCounted dials through the tunnel and counts the attempt. The watchdog
// reads totalConns to tell a tunnel the app is trying to use from an idle
// one, so every path into the tunnel (listeners and media proxy) goes here.
func (t *Tunnel) dialCounted(ctx context.Context, address string) (net.Conn, error) {
	t.stats.totalConns.Add(1)
	c, err := t.dial(ctx, "tcp", address)
	if err != nil {
		t.stats.failedConns.Add(1)
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			t.stats.dnsErrors.Add(1)
		}
		return nil, err
	}
	return c, nil
}

// dialLogged is dialTunnel plus a connection-log entry (nil handle when the
// log is off).
func (t *Tunnel) dialLogged(src, host string, port int) (net.Conn, *connLogHandle, error) {
	lh := connLogger.begin(src, host, port)
	c, err := t.dialTunnel(host, port)
	lh.dialed(err)
	return c, lh, err
}

type byteCounterWriter struct {
	dst   io.Writer
	ctr   *atomic.Int64
	local *atomic.Int64 // per-connection count for the log, or nil
	sniff *sniffer      // inspects the first client bytes, or nil
}

func (w byteCounterWriter) Write(p []byte) (int, error) {
	if w.sniff != nil {
		w.sniff.feed(p)
	}
	n, err := w.dst.Write(p)
	if n > 0 {
		w.ctr.Add(int64(n))
		if w.local != nil {
			w.local.Add(int64(n))
		}
	}
	return n, err
}

// readerOnly hides WriterTo/ReaderFrom so io.CopyBuffer really uses the
// pooled buffer instead of allocating its own 32 KiB per connection.
type readerOnly struct{ io.Reader }

// halfCloseIdleTimeout is how long a connection may stay silent after the
// client finished sending. A client that closed its socket looks the same as
// one that only shut down its sending side and still waits for the answer,
// so the connection is kept while data arrives and for this long without any
// (RFC 5382 asks NATs to keep a half-closed connection at least 4 minutes).
const halfCloseIdleTimeout = 5 * time.Minute

// readErrRecorder remembers a read error other than EOF, which io.Copy does
// not tell apart from a write error.
type readErrRecorder struct {
	r   io.Reader
	err error
}

func (e *readErrRecorder) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF {
		e.err = err
	}
	return n, err
}

// expireHalfClosed ends the relay's download side once progress stops
// changing for idle. Expired deadlines (not Close) wake a blocked read or
// write; relay then closes both connections itself.
func expireHalfClosed(client, upstream net.Conn, progress *atomic.Int64, idle time.Duration, done <-chan struct{}) {
	ticker := time.NewTicker(idle)
	defer ticker.Stop()
	last := progress.Load()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			cur := progress.Load()
			if cur == last {
				now := time.Now()
				_ = upstream.SetDeadline(now)
				_ = client.SetDeadline(now)
				return
			}
			last = cur
		}
	}
}

// relay copies both ways until either side closes. lh (may be nil) gets
// the connection's byte counts and, from the first client bytes, its TLS
// server name or plain-HTTP URL; port is the destination port.
func (t *Tunnel) relay(client net.Conn, clientReader *bufio.Reader, upstream net.Conn, lh *connLogHandle, port int) {
	if !t.trackConn(upstream) {
		_ = upstream.Close()
		lh.finish(errors.New("tunnel closing"))
		return
	}
	defer t.untrackConn(upstream)
	defer upstream.Close()
	defer lh.finish(nil)
	upCtr, downCtr := lh.counters()
	if downCtr == nil {
		downCtr = new(atomic.Int64) // expireHalfClosed needs it without the log too
	}

	_ = client.SetDeadline(time.Time{})
	t.stats.activeConns.Add(1)
	defer t.stats.activeConns.Add(-1)

	upDone, downDone := make(chan struct{}), make(chan struct{})
	go func() {
		bp := relayBufPool.Get().(*[]byte)
		up := byteCounterWriter{dst: upstream, ctr: &t.stats.txBytes, local: upCtr, sniff: newSniffer(lh, port)}
		var err error
		// Flush bytes the client pipelined behind its handshake, then read
		// straight from the socket (bufio.Reader.WriteTo would bypass bp).
		if n := clientReader.Buffered(); n > 0 {
			pending, _ := clientReader.Peek(n)
			_, err = up.Write(pending)
			_, _ = clientReader.Discard(n)
		}
		src := &readErrRecorder{r: client}
		if err == nil {
			_, _ = io.CopyBuffer(up, src, *bp)
		}
		relayBufPool.Put(bp)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = upstream.Close()
		}
		close(upDone)
		// The upstream may never answer the FIN; without these the relay (a
		// socket, two goroutines, a buffer) stayed for good.
		if src.err != nil {
			_ = upstream.SetDeadline(time.Now()) // client reset or reclaimed: nobody to answer
			return
		}
		idle := t.halfCloseIdle
		if idle <= 0 {
			idle = halfCloseIdleTimeout
		}
		expireHalfClosed(client, upstream, downCtr, idle, downDone)
	}()

	downBP := relayBufPool.Get().(*[]byte)
	_, _ = io.CopyBuffer(byteCounterWriter{dst: client, ctr: &t.stats.rxBytes, local: downCtr}, readerOnly{upstream}, *downBP)
	relayBufPool.Put(downBP)
	close(downDone)

	if cw, ok := client.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}

	timer := time.NewTimer(5 * time.Second)
	select {
	case <-upDone:
		timer.Stop()
	case <-timer.C:
	}
	_ = client.Close()
	_ = upstream.Close()
	<-upDone
}

func (t *Tunnel) ResolveInTunnel(host string, timeout time.Duration) (int, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	if t.resolver != nil {
		addrs, err := t.resolver.lookup(ctx, host)
		return len(addrs), time.Since(start), err
	}
	addrs, err := t.netStack.LookupContextHost(ctx, host)
	return len(addrs), time.Since(start), err
}

func (t *Tunnel) Status() map[string]any {
	out := map[string]any{
		"running":   !t.closed.Load(),
		"uptimeSec": int64(time.Since(t.started).Seconds()),
		"active":    t.stats.activeConns.Load(),
		"total":     t.stats.totalConns.Load(),
		"failed":    t.stats.failedConns.Load(),
		"dnsErrors": t.stats.dnsErrors.Load(),
		"socks":     t.stats.socksConns.Load(),
		"http":      t.stats.httpConns.Load(),
		"authFail":  t.stats.authFail.Load(),
		"badReq":    t.stats.badReq.Load(),
		"txBytes":   t.stats.txBytes.Load(),
		"rxBytes":   t.stats.rxBytes.Load(),
		"rebinds":   t.stats.rebinds.Load(),
		"relistens": t.stats.relistens.Load(),
		"redirect":  t.stats.redirConns.Load(),
		"webkit":    t.stats.webConns.Load(),
		"healed":    t.stats.healed.Load(),
		"media":     t.stats.mediaReqs.Load(),
	}
	if t.resolver != nil {
		t.resolver.statusFields(out)
	}

	if ipc, err := t.dev.IpcGet(); err == nil {
		var handshake, wgRx, wgTx int64
		for _, line := range strings.Split(ipc, "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			n, _ := strconv.ParseInt(v, 10, 64)
			switch k {
			case "last_handshake_time_sec":
				handshake = n
			case "rx_bytes":
				wgRx = n
			case "tx_bytes":
				wgTx = n
			}
		}
		if handshake > 0 {
			out["handshakeAgeSec"] = int64(time.Since(time.Unix(handshake, 0)).Seconds())
		} else {
			out["handshakeAgeSec"] = int64(-1)
		}
		out["wgRxBytes"] = wgRx
		out["wgTxBytes"] = wgTx
	}
	return out
}
