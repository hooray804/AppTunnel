package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

var (
	apiMu     sync.Mutex
	activeTun *Tunnel
	parked    *parkedListener // guarded by apiMu

	// lastInitErr is atomic because status queries read it while a start may
	// hold apiMu for seconds (endpoint DNS).
	lastInitErr atomic.Pointer[string]
)

func setInitErr(msg string) { lastInitErr.Store(&msg) }

func initErr() string {
	if p := lastInitErr.Load(); p != nil {
		return *p
	}
	return ""
}

// takeParkedLocked returns the listener parked by a previous failed start.
func takeParkedLocked() net.Listener {
	if parked == nil {
		return nil
	}
	ln := parked.take()
	parked = nil
	return ln
}

// parkLocked holds on to ln after a failed start so the port stays ours.
func parkLocked(ln net.Listener) {
	if ln == nil {
		return
	}
	if parked != nil {
		parked.release()
	}
	parked = parkListener(ln)
}

func marshalCJSON(v any) *C.char {
	b, err := json.Marshal(v)
	if err != nil {
		return C.CString(`{"ok":false,"error":"marshal error"}`)
	}
	return C.CString(string(b))
}

//export ATN_ValidateConfig
func ATN_ValidateConfig(confText *C.char) *C.char {
	cfg, err := ParseTunnelConfig(C.GoString(confText))
	if err != nil {
		return marshalCJSON(map[string]any{"ok": false, "error": err.Error()})
	}
	return marshalCJSON(cfg.SafeSummary())
}

//export ATN_StartTunnel
func ATN_StartTunnel(confText, user, pass *C.char, listenerFD C.int, port C.int) C.int {
	apiMu.Lock()
	defer apiMu.Unlock()

	var prebound net.Listener
	if listenerFD >= 0 {
		f := os.NewFile(uintptr(listenerFD), "apptunnel-loopback")
		ln, err := net.FileListener(f)
		_ = f.Close()
		if err != nil {
			setInitErr("loopback socket handoff failed")
			return -1
		}
		prebound = ln
		if parked != nil {
			parked.release()
			parked = nil
		}
	}

	if activeTun != nil {
		if prebound != nil {
			_ = prebound.Close()
		}
		return C.int(activeTun.Port())
	}
	if prebound == nil {
		prebound = takeParkedLocked()
	}

	cfg, err := ParseTunnelConfig(C.GoString(confText))
	if err != nil {
		parkLocked(prebound)
		setInitErr(err.Error())
		return -1
	}

	tun, err := NewTunnel(cfg, C.GoString(user), C.GoString(pass), prebound, int(port))
	if err != nil {
		parkLocked(prebound)
		setInitErr(err.Error())
		return -1
	}

	activeTun = tun
	runningTun.Store(tun)
	setInitErr("")
	return C.int(tun.Port())
}

// ATN_GetStatus never waits for a start in progress: the settings screen and
// the diagnostics report call it on the main thread.
//
//export ATN_GetStatus
func ATN_GetStatus() *C.char {
	tun := runningTun.Load()
	var st map[string]any
	if tun == nil {
		st = map[string]any{"running": false, "error": initErr()}
	} else {
		st = tun.Status()
	}
	st["redirectPending"] = redirTable.size()
	st["redirectPort4"] = auxPort(auxRedirect4)
	st["redirectPort6"] = auxPort(auxRedirect6)
	st["webkitPort"] = auxPort(auxWebKit)
	return marshalCJSON(st)
}

//export ATN_Rebind
func ATN_Rebind() C.int {
	auxHealthCheck()
	apiMu.Lock()
	tun := activeTun
	apiMu.Unlock()
	if tun == nil {
		return -1
	}
	if err := tun.Rebind(); err != nil {
		return 1
	}
	return 0
}

//export ATN_ResolveDNS
func ATN_ResolveDNS(host *C.char) *C.char {
	apiMu.Lock()
	tun := activeTun
	apiMu.Unlock()
	if tun == nil {
		return marshalCJSON(map[string]any{"ok": false, "error": "tunnel not running"})
	}
	name := strings.TrimSpace(C.GoString(host))
	if name == "" || len(name) > 253 || strings.ContainsAny(name, " \t\r\n/:") {
		return marshalCJSON(map[string]any{"ok": false, "error": "invalid hostname"})
	}
	count, dur, err := tun.ResolveInTunnel(name, 8*time.Second)
	res := map[string]any{"ok": err == nil && count > 0, "count": count, "ms": dur.Milliseconds()}
	if err != nil {
		res["error"] = "lookup failed"
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			res["error"] = "not found"
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			res["error"] = "timeout"
		}
	}
	return marshalCJSON(res)
}

// ATN_StartAux adopts the launch-lifetime loopback listeners the host
// reserved in its constructor (pass -1 to skip one): the transparent socket
// redirect for IPv4 and IPv6, and the credential-less WebKit proxy. WebKit's
// network process never sends proxy credentials (its SOCKS5 offers only "no
// auth"; HTTP CONNECT omits Proxy-Authorization), so WKWebView cannot use
// the authenticated main listener. The host reserves the sockets itself
// because the Go runtime may not be initialized yet while its constructor
// runs. Returns 0 if every given socket was adopted.
//
//export ATN_StartAux
func ATN_StartAux(redirectFD4, redirectFD6, webkitFD, mediaFD C.int) C.int {
	rc := C.int(0)
	for kind, fd := range []C.int{redirectFD4, redirectFD6, webkitFD, mediaFD} {
		if fd < 0 {
			continue
		}
		f := os.NewFile(uintptr(fd), "apptunnel-aux")
		ln, err := net.FileListener(f)
		_ = f.Close()
		if err != nil || adoptAux(kind, ln) != nil {
			rc = -1
		}
	}
	return rc
}

// ATN_AuxPort returns the port of an aux listener (0 = redirect IPv4,
// 1 = redirect IPv6, 2 = WebKit, 3 = media), or 0 if it is not running.
//
//export ATN_AuxPort
func ATN_AuxPort(kind C.int) C.int {
	return C.int(auxPort(int(kind)))
}

// ATN_RegisterRedirect records that the app socket bound to loopback
// localPort wants dst (4 or 16 address bytes) : dstPort. Called from the
// connect() hook right before it connects the socket to the redirect port.
//
//export ATN_RegisterRedirect
func ATN_RegisterRedirect(v6 C.int, localPort C.int, addr unsafe.Pointer, addrLen C.int, dstPort C.int) C.int {
	if addr == nil || (addrLen != 4 && addrLen != 16) {
		return -1
	}
	if err := registerRedirect(v6 != 0, int(localPort), C.GoBytes(addr, addrLen), int(dstPort)); err != nil {
		return -1
	}
	return 0
}

// ATN_LookupRedirect writes the original destination of a redirected socket
// (for getpeername). outAddr must hold 16 bytes; *outLen is set to 4 or 16.
//
//export ATN_LookupRedirect
func ATN_LookupRedirect(v6 C.int, localPort C.int, outAddr unsafe.Pointer, outLen *C.int, outPort *C.int) C.int {
	if outAddr == nil || outLen == nil || outPort == nil || localPort <= 0 || localPort > 65535 {
		return -1
	}
	dst, ok := redirTable.lookup(redirectKey{v6: v6 != 0, port: uint16(localPort)})
	if !ok {
		return -1
	}
	b := dst.Addr().AsSlice()
	copy(unsafe.Slice((*byte)(outAddr), 16), b)
	*outLen = C.int(len(b))
	*outPort = C.int(dst.Port())
	return 0
}

// ATN_RegisterMedia maps a remote AVURLAsset URL to the loopback media proxy
// and returns the URL to load instead (free with ATN_FreeString), or NULL.
// cookie is an optional JSON array of the asset's cookies
// ({"name","value","domain","path","secure","expires"}), sent only where
// cookie rules allow.
//
//export ATN_RegisterMedia
func ATN_RegisterMedia(rawURL, cookie *C.char, port C.int) *C.char {
	if rawURL == nil {
		return nil
	}
	c := ""
	if cookie != nil {
		c = C.GoString(cookie)
	}
	local, err := registerMedia(C.GoString(rawURL), c, int(port))
	if err != nil {
		return nil
	}
	return C.CString(local)
}

// ATN_EnsureListeners synchronously re-binds any loopback listener that died
// while the app was suspended. Cheap (a loopback probe per listener) and
// meant to run on the main thread when the app returns to the foreground,
// before its own code issues requests. A port that cannot be re-bound at the
// first attempt is retried in the background, never while the caller waits.
//
//export ATN_EnsureListeners
func ATN_EnsureListeners() {
	if t := runningTun.Load(); t != nil {
		t.ensureListener()
	}
	auxEnsureListeners()
}

// ATN_SetBypassLAN turns the LAN exception on or off for requests that reach
// the local proxies (see isAttachedLAN). Call before ATN_StartTunnel.
//
//export ATN_SetBypassLAN
func ATN_SetBypassLAN(enabled C.int) {
	lanBypass.Store(enabled != 0)
}

// ATN_SetConnLog turns the in-memory connection log on or off.
//
//export ATN_SetConnLog
func ATN_SetConnLog(enabled C.int) {
	connLogger.setEnabled(enabled != 0)
}

// ATN_GetConnLog returns {"entries": [...], "last": seq, "count": n} with
// the entries whose seq is greater than after: 0 for everything still in
// the ring, the maximum value for none (just the count).
//
//export ATN_GetConnLog
func ATN_GetConnLog(after C.ulonglong) *C.char {
	entries, last := connLogger.since(uint64(after))
	if entries == nil {
		entries = []connLogEntry{}
	}
	return marshalCJSON(map[string]any{"entries": entries, "last": last, "count": connLogger.size()})
}

//export ATN_ClearConnLog
func ATN_ClearConnLog() {
	connLogger.clear()
}

//export ATN_FreeString
func ATN_FreeString(ptr *C.char) {
	C.free(unsafe.Pointer(ptr))
}

func main() {}
