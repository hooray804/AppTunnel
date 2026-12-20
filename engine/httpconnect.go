package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
)

const (
	maxHTTPHeaderBytes = 16 * 1024
	maxHTTPHeaderLines = 64
)

var errHeaderTooLarge = errors.New("http header too large")

// readHeaderLine reads one CRLF/LF-terminated line without letting a client
// grow the buffer past budget bytes (bufio.Reader.ReadString is unbounded).
func readHeaderLine(br *bufio.Reader, budget int) (string, error) {
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(line)+len(frag) > budget {
			return "", errHeaderTooLarge
		}
		line = append(line, frag...)
		if err == nil {
			return string(line), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", err
		}
	}
}

const http407Response = "HTTP/1.1 407 Proxy Authentication Required\r\n" +
	"Proxy-Authenticate: Basic realm=\"AppTunnel\"\r\n" +
	"Content-Length: 0\r\nConnection: close\r\n\r\n"

func (t *Tunnel) handleHTTPConnect(client net.Conn, br *bufio.Reader, requireAuth bool) {
	headerLines := make([]string, 0, 8)
	totalBytes := 0
	for {
		line, err := readHeaderLine(br, maxHTTPHeaderBytes-totalBytes)
		if errors.Is(err, errHeaderTooLarge) || (err == nil && len(headerLines) >= maxHTTPHeaderLines) {
			t.stats.badReq.Add(1)
			_, _ = io.WriteString(client, "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		if err != nil {
			return
		}
		totalBytes += len(line)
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

	authed := !requireAuth
	for _, h := range headerLines[1:] {
		if authed {
			break
		}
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
	upstream, lh, err := t.dialLogged(connSrcFor(requireAuth), host, port)
	if err != nil {
		status := "502 Bad Gateway"
		if isTimeoutErr(err) {
			status = "504 Gateway Timeout"
		}
		_, _ = io.WriteString(client, "HTTP/1.1 "+status+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		upstream.Close()
		lh.finish(err)
		return
	}
	t.relay(client, br, upstream, lh, port)
}
