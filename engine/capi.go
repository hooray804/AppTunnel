package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync"
	"time"
	"unsafe"
)

var (
	apiMu       sync.Mutex
	activeTun   *Tunnel
	lastInitErr string
	parked      *parkedListener // guarded by apiMu
)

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
			lastInitErr = "loopback socket handoff failed"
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
		lastInitErr = err.Error()
		return -1
	}

	tun, err := NewTunnel(cfg, C.GoString(user), C.GoString(pass), prebound, int(port))
	if err != nil {
		parkLocked(prebound)
		lastInitErr = err.Error()
		return -1
	}

	activeTun = tun
	lastInitErr = ""
	return C.int(tun.Port())
}

//export ATN_GetStatus
func ATN_GetStatus() *C.char {
	apiMu.Lock()
	tun, initErr := activeTun, lastInitErr
	apiMu.Unlock()
	if tun == nil {
		return marshalCJSON(map[string]any{"running": false, "error": initErr})
	}
	return marshalCJSON(tun.Status())
}

//export ATN_Rebind
func ATN_Rebind() C.int {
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
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			res["error"] = "timeout"
		}
	}
	return marshalCJSON(res)
}

//export ATN_FreeString
func ATN_FreeString(ptr *C.char) {
	C.free(unsafe.Pointer(ptr))
}

func main() {}
