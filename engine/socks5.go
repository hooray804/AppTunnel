package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
)

// SOCKS5 reply codes (RFC 1928 section 6).
const (
	socksRepSuccess         = 0x00
	socksRepGeneralFailure  = 0x01
	socksRepNetUnreachable  = 0x03
	socksRepHostUnreachable = 0x04
	socksRepConnRefused     = 0x05
	socksRepCmdUnsupported  = 0x07
	socksRepAddrUnsupported = 0x08
)

func socksReply(code byte) []byte {
	return []byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// socksReplyCode maps a dial error to the closest RFC 1928 reply so clients
// (and Network.framework failover logic) can tell refusal from unreachability.
// gVisor reports TCP errors as plain strings, hence the text fallback.
func socksReplyCode(err error) byte {
	var dnsErr *net.DNSError
	msg := strings.ToLower(err.Error())
	switch {
	case errors.As(err, &dnsErr):
		return socksRepHostUnreachable
	case errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(msg, "refused"):
		return socksRepConnRefused
	case errors.Is(err, syscall.ENETUNREACH) || strings.Contains(msg, "network is unreachable"):
		return socksRepNetUnreachable
	case isTimeoutErr(err) || strings.Contains(msg, "unreachable"):
		return socksRepHostUnreachable
	default:
		return socksRepGeneralFailure
	}
}

// handleSOCKS5 serves one SOCKS5 CONNECT. With requireAuth=false (the
// WebKit-only listener) the "no authentication" method is accepted, because
// WebKit's network process never sends proxy credentials.
// connSrcFor names the listener a proxy request came through, for the log.
func connSrcFor(requireAuth bool) string {
	if requireAuth {
		return connSrcApp
	}
	return connSrcWebView
}

func (t *Tunnel) handleSOCKS5(client net.Conn, br *bufio.Reader, requireAuth bool) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x05 {
		t.stats.badReq.Add(1)
		return
	}
	var methodsBuf [255]byte
	methods := methodsBuf[:int(hdr[1])]
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	hasUserPass, hasNoAuth := false, false
	for _, m := range methods {
		switch m {
		case 0x00:
			hasNoAuth = true
		case 0x02:
			hasUserPass = true
		}
	}
	switch {
	case !requireAuth && hasNoAuth:
		if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
		t.handleSOCKS5Request(client, br, connSrcFor(requireAuth))
		return
	case !hasUserPass:
		t.stats.authFail.Add(1)
		_, _ = client.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x02}); err != nil {
		return
	}

	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x01 {
		t.stats.authFail.Add(1)
		return
	}
	var userBuf [255]byte
	user := userBuf[:int(hdr[1])]
	if _, err := io.ReadFull(br, user); err != nil {
		return
	}
	var plen [1]byte
	if _, err := io.ReadFull(br, plen[:]); err != nil {
		return
	}
	var passBuf [255]byte
	pass := passBuf[:int(plen[0])]
	if _, err := io.ReadFull(br, pass); err != nil {
		return
	}
	if !t.verifyCredentials(user, pass) {
		t.stats.authFail.Add(1)
		_, _ = client.Write([]byte{0x01, 0x01})
		return
	}
	if _, err := client.Write([]byte{0x01, 0x00}); err != nil {
		return
	}
	t.handleSOCKS5Request(client, br, connSrcFor(requireAuth))
}

// handleSOCKS5Request handles the CONNECT request after method negotiation.
func (t *Tunnel) handleSOCKS5Request(client net.Conn, br *bufio.Reader, src string) {
	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil || req[0] != 0x05 {
		t.stats.badReq.Add(1)
		return
	}
	if req[1] != 0x01 {
		t.stats.badReq.Add(1)
		_, _ = client.Write(socksReply(socksRepCmdUnsupported))
		return
	}

	var host string
	switch req[3] {
	case 0x01:
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		host = netip.AddrFrom4(b).String()
	case 0x04:
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		host = netip.AddrFrom16(b).Unmap().String()
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(br, dlen[:]); err != nil {
			return
		}
		if dlen[0] == 0 {
			t.stats.badReq.Add(1)
			_, _ = client.Write(socksReply(socksRepGeneralFailure))
			return
		}
		var dbuf [255]byte
		domain := dbuf[:int(dlen[0])]
		if _, err := io.ReadFull(br, domain); err != nil {
			return
		}
		host = string(domain)
	default:
		t.stats.badReq.Add(1)
		_, _ = client.Write(socksReply(socksRepAddrUnsupported))
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))
	if port == 0 {
		t.stats.badReq.Add(1)
		_, _ = client.Write(socksReply(socksRepGeneralFailure))
		return
	}

	t.stats.socksConns.Add(1)
	upstream, lh, err := t.dialLogged(src, host, port)
	if err != nil {
		_, _ = client.Write(socksReply(socksReplyCode(err)))
		return
	}
	if _, err := client.Write(socksReply(socksRepSuccess)); err != nil {
		upstream.Close()
		lh.finish(err)
		return
	}
	t.relay(client, br, upstream, lh, port)
}
