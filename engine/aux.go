package main

import (
	"errors"
	"net"
	"net/netip"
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
)

var (
	auxMu      sync.Mutex
	auxServers [3]*auxServer

	redirTable = newRedirectTable()
	redirSvc   = &redirectService{
		table:       redirTable,
		tunnel:      waitForActiveTunnel,
		waitTimeout: 12 * time.Second,
	}
)

func auxHandler(kind int) func(net.Conn) {
	if kind == auxWebKit {
		return redirSvc.handleWebKit
	}
	return redirSvc.handleRedirect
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
