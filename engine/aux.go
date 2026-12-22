package main

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

// runningTun mirrors activeTun for lock-free readers: aux listeners poll it
// while ATN_StartTunnel may hold apiMu for seconds (endpoint DNS).
var runningTun atomic.Pointer[Tunnel]

// waitForActiveTunnel returns the running tunnel, waiting up to timeout for
// one to come up (connections accepted while the engine is still starting).
func waitForActiveTunnel(timeout time.Duration) *Tunnel {
	deadline := time.Now().Add(timeout)
	for {
		if t := runningTun.Load(); t != nil && !t.closed.Load() {
			return t
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
}

const (
	auxRedirect4 = 0
	auxRedirect6 = 1
	auxWebKit    = 2
	auxMedia     = 3
)

var (
	auxMu      sync.Mutex
	auxServers [4]*auxServer

	redirTable = newRedirectTable()
	redirSvc   = &redirectService{
		table:       redirTable,
		tunnel:      waitForActiveTunnel,
		waitTimeout: 12 * time.Second,
	}

	mediaRegistry = newMediaTable()
	mediaHTTP     = newMediaServer(&mediaProxy{
		table:  mediaRegistry,
		port:   func() int { return auxPort(auxMedia) },
		tunnel: waitForActiveTunnel,
		wait:   12 * time.Second,
	})
)

func auxHandler(kind int) func(net.Conn) {
	switch kind {
	case auxWebKit:
		return redirSvc.handleWebKit
	case auxMedia:
		return mediaHTTP.handle
	default:
		return redirSvc.handleRedirect
	}
}

// registerMedia records a remote media URL and returns the loopback URL the
// player should load instead.
// port is the media listener's port as reserved by the host; registration
// works before the engine has adopted that socket (connections wait in its
// backlog), so a player created at launch is not left unrouted.
func registerMedia(rawURL, cookie string, port int) (string, error) {
	if port <= 0 {
		port = auxPort(auxMedia)
	}
	if port <= 0 || port > 65535 {
		return "", errors.New("media proxy not running")
	}
	u, err := url.Parse(rawURL)
	if err != nil || !isMediaScheme(u) {
		return "", errors.New("not an http(s) URL")
	}
	id, err := mediaRegistry.register(u, parseMediaCookies(cookie))
	if err != nil {
		return "", err
	}
	return mediaLocalURL(port, id, u), nil
}

// adoptAux takes ownership of a listening socket reserved by the host for
// aux listener kind. A second call for the same kind closes the new socket.
func adoptAux(kind int, ln net.Listener) error {
	if kind < 0 || kind >= len(auxServers) {
		_ = ln.Close()
		return errors.New("unknown aux listener")
	}
	auxMu.Lock()
	defer auxMu.Unlock()
	if auxServers[kind] != nil {
		_ = ln.Close()
		return nil
	}
	s, err := serveAuxListener(ln, auxHandler(kind))
	if err != nil {
		return err
	}
	auxServers[kind] = s
	return nil
}

func auxPort(kind int) int {
	if kind < 0 || kind >= len(auxServers) {
		return 0
	}
	auxMu.Lock()
	defer auxMu.Unlock()
	if s := auxServers[kind]; s != nil {
		return s.port
	}
	return 0
}

func auxHealthCheck() {
	auxMu.Lock()
	servers := auxServers
	auxMu.Unlock()
	for _, s := range servers {
		s.healthCheck()
	}
}

// auxEnsureListeners is auxHealthCheck for the main thread.
func auxEnsureListeners() {
	auxMu.Lock()
	servers := auxServers
	auxMu.Unlock()
	for _, s := range servers {
		s.ensure()
	}
}

var errBadRedirect = errors.New("invalid redirect registration")

func registerRedirect(v6 bool, localPort int, addr []byte, dstPort int) error {
	ip, ok := netip.AddrFromSlice(addr)
	if !ok || localPort <= 0 || localPort > 65535 || dstPort <= 0 || dstPort > 65535 {
		return errBadRedirect
	}
	redirTable.register(redirectKey{v6: v6, port: uint16(localPort)},
		netip.AddrPortFrom(ip.Unmap(), uint16(dstPort)))
	return nil
}
