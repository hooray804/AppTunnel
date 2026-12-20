package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Connection log for debugging (off by default). Kept in memory only, as a
// ring of the most recent entries; nothing is written to disk. HTTPS is
// encrypted end to end, so for TLS connections the log can only show the
// host the app asked for and the server name (SNI) from the ClientHello;
// full URLs are known only for plain HTTP and for media proxy requests.

const connLogCapacity = 2000

// Sources, as shown in the app.
const (
	connSrcApp     = "app"     // authenticated proxy listener (NSURLSession, streams)
	connSrcWebView = "webview" // WKWebView listener
	connSrcSocket  = "socket"  // transparently redirected socket
	connSrcMedia   = "media"   // AVPlayer media proxy
)

type connLogEntry struct {
	Seq    uint64 `json:"seq"`
	Time   int64  `json:"t"` // start, unix ms
	Src    string `json:"src"`
	Host   string `json:"host"`
	Port   int    `json:"port,omitempty"`
	SNI    string `json:"sni,omitempty"`
	URL    string `json:"url,omitempty"`
	Status int    `json:"status,omitempty"` // HTTP status (media)
	Err    string `json:"err,omitempty"`
	DialMs int64  `json:"dialMs,omitempty"`
	DurMs  int64  `json:"durMs,omitempty"`
	Up     int64  `json:"up,omitempty"`
	Down   int64  `json:"down,omitempty"`
	Open   bool   `json:"open,omitempty"`
}

type connLog struct {
	enabled atomic.Bool
	mu      sync.Mutex
	ring    []connLogEntry
	next    uint64 // seq of the next entry; seqs start at 1
	count   int    // entries currently in the ring
}

var connLogger = &connLog{next: 1}

func (l *connLog) setEnabled(on bool) { l.enabled.Store(on) }

func (l *connLog) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count
}

// begin records a new connection; nil when logging is off, and every
// method of *connLogHandle accepts a nil receiver.
func (l *connLog) begin(src, host string, port int) *connLogHandle {
	if !l.enabled.Load() {
		return nil
	}
	now := time.Now()
	l.mu.Lock()
	if l.ring == nil {
		l.ring = make([]connLogEntry, connLogCapacity)
	}
	seq := l.next
	l.next++
	if l.count < connLogCapacity {
		l.count++
	}
	l.ring[seq%connLogCapacity] = connLogEntry{
		Seq: seq, Time: now.UnixMilli(), Src: src, Host: truncate(host, 255), Port: port, Open: true,
	}
	l.mu.Unlock()
	return &connLogHandle{log: l, seq: seq, start: now}
}

// update applies fn to the entry if it is still in the ring.
func (l *connLog) update(seq uint64, fn func(*connLogEntry)) {
	l.mu.Lock()
	if l.ring != nil {
		if e := &l.ring[seq%connLogCapacity]; e.Seq == seq {
			fn(e)
		}
	}
	l.mu.Unlock()
}

// since returns entries with seq > after, oldest first, and the seq to ask
// for next time.
func (l *connLog) since(after uint64) ([]connLogEntry, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	next := l.next
	if l.ring == nil || after >= next-1 {
		return nil, next - 1
	}
	first := after + 1
	if next > connLogCapacity && first < next-connLogCapacity {
		first = next - connLogCapacity
	}
	out := make([]connLogEntry, 0, next-first)
	for s := first; s < next; s++ {
		if e := l.ring[s%connLogCapacity]; e.Seq == s {
			out = append(out, e)
		}
	}
	return out, next - 1
}

func (l *connLog) clear() {
	l.mu.Lock()
	l.ring = nil // seqs keep increasing so readers never see old entries again
	l.count = 0
	l.mu.Unlock()
}

type connLogHandle struct {
	log   *connLog
	seq   uint64
	start time.Time
	up    atomic.Int64
	down  atomic.Int64
}

func (h *connLogHandle) dialed(err error) {
	if h == nil {
		return
	}
	ms := time.Since(h.start).Milliseconds()
	h.log.update(h.seq, func(e *connLogEntry) {
		e.DialMs = ms
		if err != nil {
			e.Err = connErrText(err)
			e.Open = false
			e.DurMs = ms
		}
	})
}

func (h *connLogHandle) setDetail(sni, url string, status int) {
	if h == nil || (sni == "" && url == "" && status == 0) {
		return
	}
	h.log.update(h.seq, func(e *connLogEntry) {
		if sni != "" {
			e.SNI = truncate(sni, 255)
		}
		if url != "" {
			e.URL = truncate(url, 2048)
		}
		if status != 0 {
			e.Status = status
		}
	})
}

func (h *connLogHandle) finish(err error) {
	if h == nil {
		return
	}
	dur := time.Since(h.start).Milliseconds()
	up, down := h.up.Load(), h.down.Load()
	h.log.update(h.seq, func(e *connLogEntry) {
		e.Open = false
		e.DurMs = dur
		e.Up, e.Down = up, down
		if err != nil && e.Err == "" {
			e.Err = connErrText(err)
		}
	})
}

// counters returns the per-connection byte counters, or nil.
func (h *connLogHandle) counters() (up, down *atomic.Int64) {
	if h == nil {
		return nil, nil
	}
	return &h.up, &h.down
}

func connErrText(err error) string {
	var de *net.DNSError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &de) && de.IsNotFound:
		return "dns: not found"
	case errors.As(err, &de):
		return "dns: " + de.Err
	case isTimeoutErr(err):
		return "timeout"
	}
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && i+2 < len(s) {
		s = s[i+2:] // drop the "dial tcp 1.2.3.4:443:" prefix
	}
	return truncate(s, 120)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// sniffer collects the first bytes a client sends and extracts the TLS
// server name or, for plain HTTP, the request URL.
type sniffer struct {
	h    *connLogHandle
	port int
	buf  []byte
	done bool
}

const sniffLimit = 8192

func newSniffer(h *connLogHandle, port int) *sniffer {
	if h == nil {
		return nil
	}
	return &sniffer{h: h, port: port}
}

func (s *sniffer) feed(p []byte) {
	if s == nil || s.done {
		return
	}
	room := sniffLimit - len(s.buf)
	if len(p) > room {
		p = p[:room]
	}
	s.buf = append(s.buf, p...)
	sni, url, final := sniff(s.buf, s.port)
	if final || len(s.buf) >= sniffLimit {
		s.done = true
		s.buf = nil
		s.h.setDetail(sni, url, 0)
	}
}

// sniff inspects the start of a client stream. final is false while more
// bytes could still change the answer.
func sniff(b []byte, port int) (sni, url string, final bool) {
	if len(b) == 0 {
		return "", "", false
	}
	if b[0] == 0x16 { // TLS handshake record
		name, ok, need := parseClientHelloSNI(b)
		if need {
			return "", "", false
		}
		if ok {
			return name, "", true
		}
		return "", "", true
	}
	if b[0] >= 'A' && b[0] <= 'Z' {
		u, ok, need := parseHTTPRequestURL(b, port)
		if need {
			return "", "", false
		}
		if ok {
			return "", u, true
		}
	}
	return "", "", true
}

// parseClientHelloSNI extracts server_name from a TLS ClientHello that may
// span several records. need=true means more bytes are required.
func parseClientHelloSNI(b []byte) (name string, ok, need bool) {
	// Reassemble handshake bytes from consecutive handshake records.
	var hs []byte
	for len(b) > 0 {
		if len(b) < 5 {
			return "", false, true
		}
		if b[0] != 0x16 {
			break
		}
		n := int(binary.BigEndian.Uint16(b[3:5]))
		if n == 0 || n > 1<<14+2048 {
			return "", false, false
		}
		if len(b) < 5+n {
			hs = append(hs, b[5:]...)
			b = nil
			break
		}
		hs = append(hs, b[5:5+n]...)
		b = b[5+n:]
		if len(hs) >= 4 && len(hs) >= 4+handshakeLen(hs) {
			break
		}
	}
	if len(hs) < 4 {
		return "", false, true
	}
	if hs[0] != 0x01 { // client_hello
		return "", false, false
	}
	bodyLen := handshakeLen(hs)
	if bodyLen > 1<<16 {
		return "", false, false
	}
	if len(hs) < 4+bodyLen {
		return "", false, true
	}
	p := hs[4 : 4+bodyLen]
	// version(2) random(32)
	if len(p) < 34 {
		return "", false, false
	}
	p = p[34:]
	skip := func(lenBytes int) bool {
		if len(p) < lenBytes {
			return false
		}
		n := 0
		for i := 0; i < lenBytes; i++ {
			n = n<<8 | int(p[i])
		}
		if len(p) < lenBytes+n {
			return false
		}
		p = p[lenBytes+n:]
		return true
	}
	if !skip(1) || !skip(2) || !skip(1) { // session id, cipher suites, compression
		return "", false, false
	}
	if len(p) < 2 {
		return "", false, false // no extensions
	}
	extLen := int(binary.BigEndian.Uint16(p))
	p = p[2:]
	if len(p) < extLen {
		return "", false, false
	}
	p = p[:extLen]
	for len(p) >= 4 {
		typ := binary.BigEndian.Uint16(p)
		n := int(binary.BigEndian.Uint16(p[2:]))
		if len(p) < 4+n {
			return "", false, false
		}
		data := p[4 : 4+n]
		p = p[4+n:]
		if typ != 0 { // server_name
			continue
		}
		if len(data) < 2 {
			return "", false, false
		}
		list := data[2:]
		if l := int(binary.BigEndian.Uint16(data)); l < len(list) {
			list = list[:l]
		}
		for len(list) >= 3 {
			nt := list[0]
			nl := int(binary.BigEndian.Uint16(list[1:]))
			if len(list) < 3+nl {
				return "", false, false
			}
			if nt == 0 && nl > 0 && validHostName(list[3:3+nl]) {
				return string(list[3 : 3+nl]), true, false
			}
			list = list[3+nl:]
		}
		return "", false, false
	}
	return "", false, false
}

func handshakeLen(hs []byte) int {
	return int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
}

func validHostName(b []byte) bool {
	if len(b) > 253 {
		return false
	}
	for _, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

var httpMethods = []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "PATCH ", "OPTIONS "}

// parseHTTPRequestURL reconstructs the URL of a plain HTTP/1.x request from
// its request line and Host header.
func parseHTTPRequestURL(b []byte, port int) (url string, ok, need bool) {
	method := ""
	for _, m := range httpMethods {
		if len(b) < len(m) {
			if bytes.HasPrefix([]byte(m), b) {
				return "", false, true
			}
			continue
		}
		if bytes.HasPrefix(b, []byte(m)) {
			method = m
			break
		}
	}
	if method == "" {
		return "", false, false
	}
	end := bytes.Index(b, []byte("\r\n\r\n"))
	if end < 0 {
		return "", false, len(b) < sniffLimit
	}
	lines := strings.Split(string(b[:end]), "\r\n")
	parts := strings.Split(lines[0], " ")
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/1.") {
		return "", false, false
	}
	target := parts[1]
	if strings.HasPrefix(target, "http://") {
		return truncate(strings.TrimSpace(method)+" "+target, 2048), true, false
	}
	host := ""
	for _, l := range lines[1:] {
		if k, v, found := strings.Cut(l, ":"); found && strings.EqualFold(strings.TrimSpace(k), "host") {
			host = strings.TrimSpace(v)
			break
		}
	}
	if host == "" || !strings.HasPrefix(target, "/") || !validHostName([]byte(strings.Split(host, ":")[0])) {
		return "", false, false
	}
	if port != 80 && port != 0 && !strings.Contains(host, ":") {
		host += ":" + strconv.Itoa(port)
	}
	return truncate(strings.TrimSpace(method)+" http://"+host+target, 2048), true, false
}
