package main

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
)

// handleSOCKS5 implements RFC 1928 + RFC 1929 (username/password auth, CONNECT only).
func (t *Tunnel) handleSOCKS5(client net.Conn, br *bufio.Reader) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x05 {
		t.stats.badReq.Add(1)
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	hasUserPass := false
	for _, m := range methods {
		if m == 0x02 {
			hasUserPass = true
			break
		}
	}
	if !hasUserPass {
		t.stats.authFail.Add(1)
		_, _ = client.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x02}); err != nil {
		return
	}

	// RFC 1929 sub-negotiation: VER(1) ULEN(1) UNAME PLEN(1) PASSWD
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x01 {
		t.stats.authFail.Add(1)
		return
	}
	user := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, user); err != nil {
		return
	}
	var plen [1]byte
	if _, err := io.ReadFull(br, plen[:]); err != nil {
		return
	}
	pass := make([]byte, int(plen[0]))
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

	// Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil || req[0] != 0x05 {
		t.stats.badReq.Add(1)
		return
	}
	if req[1] != 0x01 { // CONNECT only
		t.stats.badReq.Add(1)
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 0x01: // IPv4
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		host = netip.AddrFrom4(b).String()
	case 0x04: // IPv6
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		host = netip.AddrFrom16(b).Unmap().String()
	case 0x03: // Domain
		var dlen [1]byte
		if _, err := io.ReadFull(br, dlen[:]); err != nil || dlen[0] == 0 {
			return
		}
		dbuf := make([]byte, int(dlen[0]))
		if _, err := io.ReadFull(br, dbuf); err != nil {
			return
		}
		host = string(dbuf)
	default:
		t.stats.badReq.Add(1)
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))
	if port == 0 {
		t.stats.badReq.Add(1)
		return
	}

	t.stats.socksConns.Add(1)
	upstream, err := t.dialTunnel(host, port)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		upstream.Close()
		return
	}
	t.relay(client, br, upstream)
}
