package main

import (
	"bufio"
	"encoding/base64"
	"io"
	"net"
	"strconv"
	"strings"
)

const http407Response = "HTTP/1.1 407 Proxy Authentication Required\r\n" +
	"Proxy-Authenticate: Basic realm=\"AppTunnel\"\r\n" +
	"Content-Length: 0\r\nConnection: close\r\n\r\n"

// handleHTTPConnect handles authenticated HTTP/1.1 CONNECT tunneling.
func (t *Tunnel) handleHTTPConnect(client net.Conn, br *bufio.Reader) {
	var headerLines []string
	totalBytes := 0
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		totalBytes += len(line)
		if totalBytes > 16*1024 {
			t.stats.badReq.Add(1)
			_, _ = io.WriteString(client, "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n")
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		headerLines = append(headerLines, line)
	}
	if len(headerLines) == 0 {
		return
	}

	fields := strings.Fields(headerLines[0])
	if len(fields) != 3 || fields[0] != "CONNECT" || !strings.HasPrefix(fields[2], "HTTP/1.") {
		t.stats.badReq.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	authed := false
	for _, h := range headerLines[1:] {
		k, v, ok := strings.Cut(h, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "Proxy-Authorization") {
			continue
		}
		scheme, token, _ := strings.Cut(strings.TrimSpace(v), " ")
		if !strings.EqualFold(scheme, "Basic") {
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(token))
		if err != nil {
			continue
		}
		u, p, ok := strings.Cut(string(decoded), ":")
		if ok && t.verifyCredentials([]byte(u), []byte(p)) {
			authed = true
			break
		}
	}
	if !authed {
		t.stats.authFail.Add(1)
		_, _ = io.WriteString(client, http407Response)
		return
	}

	host, portStr, err := net.SplitHostPort(fields[1])
	port, perr := strconv.Atoi(portStr)
	if err != nil || perr != nil || host == "" || port < 1 || port > 65535 {
		t.stats.badReq.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	t.stats.httpConns.Add(1)
	upstream, err := t.dialTunnel(host, port)
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		upstream.Close()
		return
	}
	t.relay(client, br, upstream)
}
