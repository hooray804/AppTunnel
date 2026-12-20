package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Media routing for AVFoundation.
//
// AVPlayer / AVURLAsset network requests are made by a system media process
// (mediaserverd), not by the app, so no in-process hook or proxy setting can
// reach them: media streams left from the device's real IP even when every
// app request went through the tunnel. The host rewrites remote AVURLAsset
// URLs to this loopback HTTP proxy, which fetches the original through the
// tunnel and streams it back. HLS playlists are rewritten so that variant
// playlists, segments, init maps and AES-128 keys come back here as well.
//
// Each registered asset gets an unguessable 128-bit id; requests without a
// known id are refused, so other processes cannot use this as an open proxy.

const (
	mediaPathPrefix     = "/m/"
	maxPlaylistBytes    = 8 << 20
	mediaEntryTTL       = 12 * time.Hour
	mediaTableSoftLimit = 2048
	mediaTableHardLimit = 8192
)

type mediaEntry struct {
	origin  *url.URL
	cookies []mediaCookie
	created time.Time
}

// mediaCookie is one of the cookies the app gave the asset
// (AVURLAssetHTTPCookiesKey), with the attributes that decide where it may
// be sent. AVFoundation applies cookie rules to them; so does the proxy,
// because a playlist can point at other hosts (ad and tracking servers,
// third-party CDNs) and at plain-HTTP URLs.
type mediaCookie struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	Domain  string `json:"domain"`  // ".example.com" for domain cookies, else host-only
	Path    string `json:"path"`    // "/" if empty
	Secure  bool   `json:"secure"`  // only over https
	Expires int64  `json:"expires"` // unix seconds; 0 for session cookies
}

// parseMediaCookies reads the JSON array the host passes; anything else
// yields no cookies.
func parseMediaCookies(s string) []mediaCookie {
	if s == "" {
		return nil
	}
	var cs []mediaCookie
	if json.Unmarshal([]byte(s), &cs) != nil {
		return nil
	}
	return cs
}

// cookieHeader returns the Cookie header for a request to u (RFC 6265
// domain-, path- and secure-matching), or "".
func (e *mediaEntry) cookieHeader(u *url.URL) string {
	if len(e.cookies) == 0 {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	now := time.Now().Unix()
	var b strings.Builder
	for _, c := range e.cookies {
		if c.Name == "" || (c.Secure && u.Scheme != "https") || (c.Expires > 0 && c.Expires < now) {
			continue
		}
		domain := strings.ToLower(c.Domain)
		if domain == "" {
			domain = strings.ToLower(e.origin.Hostname())
		}
		if strings.HasPrefix(domain, ".") {
			if host != domain[1:] && !strings.HasSuffix(host, domain) {
				continue
			}
		} else if host != domain {
			continue
		}
		cp := c.Path
		if cp == "" {
			cp = "/"
		}
		if path != cp && !(strings.HasPrefix(path, cp) && (strings.HasSuffix(cp, "/") || path[len(cp)] == '/')) {
			continue
		}
		if b.Len() > 0 {
			b.WriteString("; ")
		}
		b.WriteString(c.Name)
		b.WriteByte('=')
		b.WriteString(c.Value)
	}
	return b.String()
}

type mediaTable struct {
	mu sync.Mutex
	m  map[string]*mediaEntry
}

func newMediaTable() *mediaTable { return &mediaTable{m: make(map[string]*mediaEntry)} }

// register stores origin and returns its id.
func (mt *mediaTable) register(origin *url.URL, cookies []mediaCookie) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b[:])
	now := time.Now()
	mt.mu.Lock()
	defer mt.mu.Unlock()
	if len(mt.m) >= mediaTableSoftLimit {
		for k, e := range mt.m {
			if now.Sub(e.created) > mediaEntryTTL {
				delete(mt.m, k)
			}
		}
		// Every asset an app creates registers here (a music app: one per
		// track), so a long session can pass the soft limit with nothing
		// expired. Past the hard limit the oldest entry goes; it belongs to
		// an asset created thousands of assets ago.
		if len(mt.m) >= mediaTableHardLimit {
			var oldestKey string
			var oldest time.Time
			for k, e := range mt.m {
				if oldestKey == "" || e.created.Before(oldest) {
					oldestKey, oldest = k, e.created
				}
			}
			delete(mt.m, oldestKey)
		}
	}
	mt.m[id] = &mediaEntry{origin: origin, cookies: cookies, created: now}
	return id, nil
}

func (mt *mediaTable) get(id string) *mediaEntry {
	mt.mu.Lock()
	defer mt.mu.Unlock()
	return mt.m[id]
}

func isMediaScheme(u *url.URL) bool {
	return u != nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// mediaLocalURL builds the loopback URL for target under asset id.
func mediaLocalURL(port int, id string, target *url.URL) string {
	return "http://127.0.0.1:" + strconv.Itoa(port) + mediaPathPrefix + id + "/" +
		base64.RawURLEncoding.EncodeToString([]byte(target.String()))
}

// parseMediaPath splits "/m/<id>[/<b64url>]".
func parseMediaPath(p string) (id, encoded string, ok bool) {
	if !strings.HasPrefix(p, mediaPathPrefix) {
		return "", "", false
	}
	rest := p[len(mediaPathPrefix):]
	id, encoded, _ = strings.Cut(rest, "/")
	if len(id) != 32 {
		return "", "", false
	}
	if _, err := hex.DecodeString(id); err != nil {
		return "", "", false
	}
	return id, encoded, true
}

func isPlaylist(target *url.URL, contentType string) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "mpegurl") {
		return true
	}
	return strings.HasSuffix(strings.ToLower(target.Path), ".m3u8")
}

// mayBePlaylist reports whether a response not labeled as a playlist could
// still be one (servers send HLS as text/plain or octet-stream). Media
// types are never inspected.
func mayBePlaylist(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	return ct == "" || strings.HasPrefix(ct, "text/") ||
		strings.HasPrefix(ct, "application/octet-stream") || strings.HasPrefix(ct, "binary/octet-stream")
}

func looksLikePlaylist(head []byte) bool {
	head = bytes.TrimPrefix(head, []byte("\xEF\xBB\xBF"))
	return bytes.HasPrefix(head, []byte("#EXTM3U"))
}

// rewritePlaylist points every http(s) URI of an HLS playlist (resolved
// against base) at the local proxy. Other schemes (skd://, data:) are left
// alone: FairPlay key requests are handled by the app itself.
func rewritePlaylist(body []byte, base *url.URL, local func(*url.URL) string) []byte {
	rewrite := func(raw string) string {
		ref, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			return raw
		}
		abs := base.ResolveReference(ref)
		if !isMediaScheme(abs) {
			return raw
		}
		return local(abs)
	}
	var out bytes.Buffer
	out.Grow(len(body) + len(body)/2)
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64*1024), maxPlaylistBytes)
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "":
			out.WriteString(line)
		case strings.HasPrefix(trimmed, "#"):
			out.WriteString(rewriteURIAttributes(line, rewrite))
		default:
			out.WriteString(rewrite(trimmed))
		}
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// rewriteURIAttributes rewrites URI="..." attributes of a tag line
// (EXT-X-KEY, EXT-X-MAP, EXT-X-MEDIA, EXT-X-I-FRAME-STREAM-INF, ...).
func rewriteURIAttributes(line string, rewrite func(string) string) string {
	const key = `URI="`
	var out strings.Builder
	rest := line
	for {
		i := strings.Index(rest, key)
		if i < 0 {
			out.WriteString(rest)
			return out.String()
		}
		// Only a real attribute: at the start of the attribute list.
		if i > 0 && rest[i-1] != ':' && rest[i-1] != ',' {
			out.WriteString(rest[:i+len(key)])
			rest = rest[i+len(key):]
			continue
		}
		out.WriteString(rest[:i+len(key)])
		rest = rest[i+len(key):]
		j := strings.IndexByte(rest, '"')
		if j < 0 {
			out.WriteString(rest)
			return out.String()
		}
		out.WriteString(rewrite(rest[:j]))
		rest = rest[j:]
	}
}

var hopByHopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

type mediaProxy struct {
	table  *mediaTable
	port   func() int
	tunnel func(timeout time.Duration) *Tunnel
	wait   time.Duration

	clientsMu sync.Mutex
	clients   map[*Tunnel]*http.Client
}

func (mp *mediaProxy) client(t *Tunnel) *http.Client {
	mp.clientsMu.Lock()
	defer mp.clientsMu.Unlock()
	if mp.clients == nil {
		mp.clients = make(map[*Tunnel]*http.Client)
	}
	if c := mp.clients[t]; c != nil {
		return c
	}
	for old, c := range mp.clients { // previous tunnel instances
		if old.closed.Load() {
			c.CloseIdleConnections()
			delete(mp.clients, old)
		}
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if t.dial == nil {
				return nil, errors.New("tunnel has no dialer")
			}
			// Counted like the listeners' dials: a player resumed in the
			// background (lock screen, headphones) can be the tunnel's only
			// user, and uncounted dials left a dead WireGuard socket unhealed
			// until the app came to the foreground.
			return t.dialCounted(ctx, addr) // hostnames resolve inside the tunnel
		},
		ForceAttemptHTTP2:     true,
		DisableCompression:    true, // pass bytes through untouched
		MaxIdleConnsPerHost:   6,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	c := &http.Client{
		Transport: tr,
		// The asset's own cookies are chosen again for each redirect target
		// instead of carrying the first hop's Cookie header along. A Cookie
		// header from the player keeps net/http's default handling.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if e, ok := req.Context().Value(mediaEntryKey{}).(*mediaEntry); ok {
				req.Header.Del("Cookie")
				if h := e.cookieHeader(req.URL); h != "" {
					req.Header.Set("Cookie", h)
				}
			}
			return nil
		},
	}
	mp.clients[t] = c
	return c
}

func (mp *mediaProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id, encoded, ok := parseMediaPath(r.URL.Path)
	entry := mp.table.get(id)
	if !ok || entry == nil {
		http.NotFound(w, r)
		return
	}
	target := entry.origin
	if encoded != "" {
		raw, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		u, err := url.Parse(string(raw))
		if err != nil || !isMediaScheme(u) {
			http.NotFound(w, r)
			return
		}
		target = u
	}
	tun := mp.tunnel(mp.wait)
	if tun == nil {
		http.Error(w, "tunnel unavailable", http.StatusBadGateway)
		return
	}

	// A Cookie header from the player comes from the app's own header
	// fields for the asset (AVURLAssetHTTPHeaderFieldsKey), which
	// AVFoundation sends with every request of the asset; it is forwarded
	// as is. Otherwise the asset's cookies are chosen per target.
	ownCookies := r.Header.Get("Cookie") == ""
	ctx := r.Context()
	if ownCookies {
		ctx = context.WithValue(ctx, mediaEntryKey{}, entry)
	}
	out, err := http.NewRequestWithContext(ctx, r.Method, target.String(), nil)
	if err != nil {
		http.Error(w, "bad target", http.StatusBadGateway)
		return
	}
	for k, vs := range r.Header {
		out.Header[k] = append([]string(nil), vs...)
	}
	for _, h := range hopByHopHeaders {
		out.Header.Del(h)
	}
	out.Header.Del("Host")
	// Ask for identity encoding explicitly (no header means any coding is
	// acceptable): playlists must be readable to be rewritten. Media
	// segments are not compressed anyway.
	out.Header.Set("Accept-Encoding", "identity")
	if strings.HasSuffix(strings.ToLower(target.Path), ".m3u8") {
		out.Header.Del("Range") // the playlist is rewritten as a whole
	}
	if ownCookies {
		if h := entry.cookieHeader(target); h != "" {
			out.Header.Set("Cookie", h)
		}
	}

	dstPort, _ := strconv.Atoi(target.Port())
	if dstPort == 0 {
		dstPort = 80
		if target.Scheme == "https" {
			dstPort = 443
		}
	}
	lh := connLogger.begin(connSrcMedia, target.Hostname(), dstPort)
	lh.setDetail("", r.Method+" "+target.String(), 0)
	var mediaErr error
	defer func() { lh.finish(mediaErr) }()

	resp, err := mp.client(tun).Do(out)
	lh.dialed(nil)
	if err != nil {
		mediaErr = err
		status := http.StatusBadGateway
		if isTimeoutErr(err) {
			status = http.StatusGatewayTimeout
		}
		http.Error(w, "upstream error", status)
		return
	}
	defer resp.Body.Close()
	lh.setDetail("", "", resp.StatusCode)
	_, downCtr := lh.counters()

	final := target
	if resp.Request != nil && resp.Request.URL != nil {
		final = resp.Request.URL // relative playlist URIs resolve against redirects
	}
	// A playlist that reached the player unrewritten would make it fetch
	// segments and keys directly, from the real IP. So playlists are
	// recognized by content too, a partial (Range) playlist is fetched again
	// whole, compressed ones are decoded, and ones that cannot be decoded
	// are refused rather than passed through.
	var body io.Reader = resp.Body
	playlist := isPlaylist(final, resp.Header.Get("Content-Type"))
	if !playlist && (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent) &&
		mayBePlaylist(resp.Header.Get("Content-Type")) && resp.Header.Get("Content-Encoding") == "" {
		br := bufio.NewReaderSize(resp.Body, 512)
		head, _ := br.Peek(10)
		playlist = looksLikePlaylist(head)
		body = br
	}
	if playlist && resp.StatusCode == http.StatusPartialContent {
		_ = resp.Body.Close()
		out.Header.Del("Range")
		if resp, err = mp.client(tun).Do(out); err != nil {
			mediaErr = err
			http.Error(w, "upstream error", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		lh.setDetail("", "", resp.StatusCode)
		body = resp.Body
		if resp.Request != nil && resp.Request.URL != nil {
			final = resp.Request.URL
		}
	}
	if playlist && resp.StatusCode == http.StatusOK {
		switch strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))) {
		case "", "identity":
		case "gzip", "x-gzip":
			zr, err := gzip.NewReader(body)
			if err != nil {
				http.Error(w, "playlist unavailable", http.StatusBadGateway)
				return
			}
			defer zr.Close()
			body = zr
		default:
			http.Error(w, "playlist encoding not supported", http.StatusBadGateway)
			return
		}
		data, err := io.ReadAll(io.LimitReader(body, maxPlaylistBytes+1))
		if err != nil || len(data) > maxPlaylistBytes {
			http.Error(w, "playlist unavailable", http.StatusBadGateway)
			return
		}
		port := mp.port()
		rewritten := rewritePlaylist(data, final, func(u *url.URL) string { return mediaLocalURL(port, id, u) })
		copyResponseHeaders(w.Header(), resp.Header)
		w.Header().Del("Content-Length")
		w.Header().Del("Content-Range")
		w.Header().Del("Accept-Ranges")
		w.Header().Del("Content-Encoding")
		w.Header().Set("Content-Length", strconv.Itoa(len(rewritten)))
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(rewritten)
		}
		if downCtr != nil {
			downCtr.Add(int64(len(data)))
		}
		tun.stats.mediaReqs.Add(1)
		return
	}

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	tun.stats.mediaReqs.Add(1)
	if r.Method == http.MethodHead {
		return
	}
	bp := relayBufPool.Get().(*[]byte)
	defer relayBufPool.Put(bp)
	_, _ = io.CopyBuffer(byteCounterWriter{dst: writerOnly{w}, ctr: &tun.stats.rxBytes, local: downCtr}, readerOnly{body}, *bp)
}

type writerOnly struct{ io.Writer }

// mediaEntryKey carries the asset's entry in the upstream request context,
// for choosing cookies on redirects.
type mediaEntryKey struct{}

func copyResponseHeaders(dst, src http.Header) {
	for k, vs := range src {
		dst[k] = append([]string(nil), vs...)
	}
	for _, h := range hopByHopHeaders {
		dst.Del(h)
	}
}

// mediaServer serves the proxy on an aux listener's connections.
type mediaServer struct {
	proxy *mediaProxy
	conns chan net.Conn
	once  sync.Once
}

func newMediaServer(mp *mediaProxy) *mediaServer {
	return &mediaServer{proxy: mp, conns: make(chan net.Conn, 64)}
}

// handle hands an accepted connection to the HTTP server.
func (ms *mediaServer) handle(c net.Conn) {
	ms.once.Do(func() {
		srv := &http.Server{
			Handler:           ms.proxy,
			ReadHeaderTimeout: 20 * time.Second,
			IdleTimeout:       90 * time.Second,
			MaxHeaderBytes:    64 << 10,
		}
		go func() { _ = srv.Serve(&chanListener{conns: ms.conns}) }()
	})
	ms.conns <- c
}

// chanListener feeds net/http with connections from an aux listener, which
// owns the real socket (and its re-binding).
type chanListener struct {
	conns chan net.Conn
}

func (l *chanListener) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (l *chanListener) Close() error { return nil }

func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
