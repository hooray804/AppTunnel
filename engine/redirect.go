package main

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Transparent socket redirection.
//
// Apps that bring their own network stack (Chromium/Cronet in YouTube and
// YouTube Music, gRPC, custom C++ engines) open BSD sockets directly and
// never consult NSURLSession or Network.framework proxy settings. The
// Objective-C side rebinds connect() in the app's own images: a TCP socket
// headed off-device is bound to a loopback source port, that port is
// registered here together with the real destination, and the socket is
// connected to a redirect listener instead. The listener looks the peer's
// source port up, dials the real destination inside the WireGuard tunnel and
// relays bytes untouched (TLS stays end to end).
//
// The listener needs no credentials: a connection is only served when its
// source port was registered by this process, and that port is already bound
// by the app's socket, so another process cannot present it.

type redirectKey struct {
	v6   bool
	port uint16
}

type redirectEntry struct {
	dst      netip.AddrPort
	created  time.Time
	accepted bool
}

const (
	redirectTableSoftLimit = 4096
	redirectStaleAfter     = 2 * time.Minute
)

type redirectTable struct {
	mu sync.Mutex
	m  map[redirectKey]*redirectEntry
}

func newRedirectTable() *redirectTable {
	return &redirectTable{m: make(map[redirectKey]*redirectEntry)}
}

func (rt *redirectTable) register(k redirectKey, dst netip.AddrPort) {
	now := time.Now()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.m) >= redirectTableSoftLimit {
		// Entries whose connect() never reached us (failed, cancelled).
		for key, e := range rt.m {
			if !e.accepted && now.Sub(e.created) > redirectStaleAfter {
				delete(rt.m, key)
			}
		}
	}
	rt.m[k] = &redirectEntry{dst: dst, created: now}
}

// claim returns the pending entry for k and marks it in use.
func (rt *redirectTable) claim(k redirectKey) *redirectEntry {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	e := rt.m[k]
	if e == nil || e.accepted {
		return nil
	}
	e.accepted = true
	return e
}

func (rt *redirectTable) lookup(k redirectKey) (netip.AddrPort, bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if e := rt.m[k]; e != nil {
		return e.dst, true
	}
	return netip.AddrPort{}, false
}

// release drops e once its connection is done, unless the port was reused.
func (rt *redirectTable) release(k redirectKey, e *redirectEntry) {
	rt.mu.Lock()
	if rt.m[k] == e {
		delete(rt.m, k)
	}
	rt.mu.Unlock()
}

func (rt *redirectTable) size() int {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return len(rt.m)
}

func keyForConn(c net.Conn) (redirectKey, bool) {
	ra, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return redirectKey{}, false
	}
	return redirectKey{v6: ra.IP.To4() == nil, port: uint16(ra.Port)}, true
}

// auxServer is a loopback listener that is independent of the tunnel's life
// cycle: it exists from launch so the host app's proxy configuration and
// socket hooks can point at a fixed port, and its handler waits for the
// tunnel to come up.
type auxServer struct {
	network string
	host    string
	port    int
	handle  func(net.Conn)

	mu     sync.Mutex
	ln     net.Listener
	closed atomic.Bool
}

func startAuxServer(network, host string, handle func(net.Conn)) (*auxServer, error) {
	ln, err := net.Listen(network, net.JoinHostPort(host, "0"))
	if err != nil {
		return nil, err
	}
	return serveAuxListener(ln, handle)
}

// serveAuxListener takes over an already bound TCP listener (the host side
// reserves these sockets at launch so their ports are known immediately).
func serveAuxListener(ln net.Listener, handle func(net.Conn)) (*auxServer, error) {
	ta, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return nil, errors.New("aux listener is not TCP")
	}
	network := "tcp6"
	if ta.IP.To4() != nil {
		network = "tcp4"
	}
	s := &auxServer{
		network: network,
		host:    ta.IP.String(),
		port:    ta.Port,
		handle:  handle,
		ln:      ln,
	}
	go s.acceptLoop(ln)
	return s, nil
}

func (s *auxServer) acceptLoop(ln net.Listener) {
	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if s.closed.Load() {
				return
			}
			if isTransientAcceptErr(err) {
				backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
				time.Sleep(backoff)
				continue
			}
			s.relisten(ln)
			return
		}
		backoff = 0
		go s.handle(c)
	}
}

// relisten re-binds the same port after the socket died (e.g. reclaimed
// while the app was suspended). The port must not change: it is baked into
// proxy configurations and socket hooks for the whole launch.
func (s *auxServer) relisten(old net.Listener) {
	for attempt := 0; attempt < 20 && !s.closed.Load(); attempt++ {
		if s.tryRelisten(old) {
			return
		}
		time.Sleep(min(time.Duration(attempt+1)*150*time.Millisecond, 2*time.Second))
	}
}

// tryRelisten makes one attempt and reports whether nothing is left to do
// (bound again, by this call or another).
func (s *auxServer) tryRelisten(old net.Listener) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != old {
		return true
	}
	_ = old.Close()
	ln, err := net.Listen(s.network, net.JoinHostPort(s.host, strconv.Itoa(s.port)))
	if err != nil {
		return false
	}
	s.ln = ln
	go s.acceptLoop(ln)
	return true
}

// dead returns the current listener if it stopped accepting, else nil.
func (s *auxServer) dead() net.Listener {
	if s == nil || s.closed.Load() {
		return nil
	}
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if !probeLoopback(s.network, s.host, s.port) {
		return nil
	}
	return ln
}

// healthCheck probes the listener and re-binds it if it stopped accepting.
func (s *auxServer) healthCheck() {
	if ln := s.dead(); ln != nil {
		s.relisten(ln)
	}
}

// ensure is healthCheck for the main thread: one attempt, retries go on in
// the background.
func (s *auxServer) ensure() {
	if ln := s.dead(); ln != nil && !s.tryRelisten(ln) {
		go s.relisten(ln)
	}
}

func (s *auxServer) Close() {
	if s == nil || s.closed.Swap(true) {
		return
	}
	s.mu.Lock()
	_ = s.ln.Close()
	s.mu.Unlock()
}

// redirectService wires the redirect table and listeners to a tunnel.
type redirectService struct {
	table *redirectTable
	// tunnel returns the running tunnel, waiting up to timeout for one.
	tunnel      func(timeout time.Duration) *Tunnel
	waitTimeout time.Duration
}

func (rs *redirectService) handleRedirect(c net.Conn) {
	k, ok := keyForConn(c)
	if !ok {
		resetClose(c)
		return
	}
	e := rs.table.claim(k)
	if e == nil {
		// Not a socket this process redirected (port scan, stale entry).
		resetClose(c)
		return
	}
	defer rs.table.release(k, e)
	tun := rs.tunnel(rs.waitTimeout)
	if tun == nil {
		resetClose(c)
		return
	}
	tun.serveRedirect(c, e.dst)
}

func (rs *redirectService) handleWebKit(c net.Conn) {
	tun := rs.tunnel(rs.waitTimeout)
	if tun == nil {
		resetClose(c)
		return
	}
	tun.serveWebKitClient(c)
}
