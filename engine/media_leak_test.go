package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type mediaHarness struct {
	t      *testing.T
	table  *mediaTable
	port   int
	tun    *Tunnel
	client *http.Client
}

func newMediaHarness(t *testing.T) *mediaHarness {
	t.Helper()
	tun, _ := newTestTunnel(t)
	h := &mediaHarness{t: t, table: newMediaTable(), tun: tun, client: &http.Client{Timeout: 5 * time.Second}}
	mp := &mediaProxy{table: h.table, port: func() int { return h.port },
		tunnel: func(time.Duration) *Tunnel { return tun }, wait: time.Second}
	srv, err := startAuxServer("tcp4", "127.0.0.1", newMediaServer(mp).handle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	h.port = srv.port
	return h
}

func (h *mediaHarness) register(raw string, cookies []mediaCookie) (string, string) {
	h.t.Helper()
	u, _ := url.Parse(raw)
	id, err := h.table.register(u, cookies)
	if err != nil {
		h.t.Fatal(err)
	}
	return id, mediaLocalURL(h.port, id, u)
}

func (h *mediaHarness) get(u string, hdr map[string]string) (*http.Response, string) {
	h.t.Helper()
	req, _ := http.NewRequest("GET", u, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// Cookies given with the asset follow cookie rules: not sent to other
// hosts the playlist points at, and Secure ones never over plain HTTP.
func TestMediaCookiesStayOnTheirDomain(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{}
	record := func(name string, r *http.Request) {
		mu.Lock()
		seen[name] = r.Header.Get("Cookie")
		mu.Unlock()
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record("other", r)
		_, _ = io.WriteString(w, "segment")
	}))
	defer other.Close()
	var originURL string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r.URL.Path, r)
		switch r.URL.Path {
		case "/master.m3u8":
			w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
			// Cookies ignore ports, so the other host needs another name.
			otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
			_, _ = io.WriteString(w, "#EXTM3U\n#EXTINF:6,\n"+otherURL+"/ad.ts\n#EXTINF:6,\n"+originURL+"/private/seg.ts\n")
		default:
			_, _ = io.WriteString(w, "segment")
		}
	}))
	defer origin.Close()
	originURL = origin.URL
	host, _, _ := strings.Cut(strings.TrimPrefix(origin.URL, "http://"), ":")

	h := newMediaHarness(t)
	_, local := h.register(origin.URL+"/master.m3u8", []mediaCookie{
		{Name: "session", Value: "s3cr3t", Domain: host, Path: "/"},
		{Name: "secure", Value: "x", Domain: host, Path: "/", Secure: true},
		{Name: "scoped", Value: "y", Domain: host, Path: "/private"},
	})
	_, body := h.get(local, nil)
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "http://127.0.0.1") {
			h.get(line, nil)
		}
	}
	// A Cookie header from the player (the app's AVURLAssetHTTPHeaderFieldsKey)
	// is forwarded unchanged, as AVFoundation itself would send it.
	h.get(local, map[string]string{"Cookie": "fromapp=1"})
	mu.Lock()
	ownHeader := seen["/master.m3u8"]
	mu.Unlock()
	if ownHeader != "fromapp=1" {
		t.Errorf("player's Cookie header replaced: %q", ownHeader)
	}
	h.get(local, nil)

	mu.Lock()
	defer mu.Unlock()
	if seen["/master.m3u8"] != "session=s3cr3t" {
		t.Errorf("origin playlist got %q", seen["/master.m3u8"])
	}
	if seen["/private/seg.ts"] != "session=s3cr3t; scoped=y" {
		t.Errorf("origin segment got %q", seen["/private/seg.ts"])
	}
	if c, ok := seen["other"]; !ok || c != "" {
		t.Errorf("other host: reached=%v cookie %q", ok, c)
	}
}

func TestMediaCookieMatching(t *testing.T) {
	u := func(s string) *url.URL { x, _ := url.Parse(s); return x }
	e := &mediaEntry{cookies: []mediaCookie{
		{Name: "a", Value: "1", Domain: ".example.com", Path: "/"},
		{Name: "b", Value: "2", Domain: "cdn.example.com", Path: "/v"},
		{Name: "c", Value: "3", Domain: "example.com", Path: "/", Secure: true},
		{Name: "d", Value: "4", Domain: ".example.com", Path: "/", Expires: time.Now().Add(-time.Hour).Unix()},
	}}
	cases := map[string]string{
		"https://example.com/x":         "a=1; c=3",
		"http://example.com/x":          "a=1",
		"https://cdn.example.com/v/1":   "a=1; b=2",
		"https://cdn.example.com/video": "a=1",
		"https://x.cdn.example.com/v/1": "a=1",
		"https://badexample.com/":       "",
		"https://example.com.evil/":     "",
	}
	for raw, want := range cases {
		if got := e.cookieHeader(u(raw)); got != want {
			t.Errorf("%s: got %q want %q", raw, got, want)
		}
	}
}

// A playlist must be rewritten even when it arrives gzip-compressed, from a
// URL without .m3u8, or labeled text/plain; otherwise the player fetches
// its segments directly from the real IP.
func TestMediaPlaylistAlwaysRewritten(t *testing.T) {
	playlist := "#EXTM3U\n#EXTINF:6,\nhttps://cdn.test/seg0.ts\n"
	var gzipped bytes.Buffer
	zw := gzip.NewWriter(&gzipped)
	_, _ = zw.Write([]byte(playlist))
	_ = zw.Close()
	var gotAE string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gz":
			gotAE = r.Header.Get("Accept-Encoding")
			w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzipped.Bytes())
		case "/br":
			w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write([]byte{1, 2, 3})
		case "/range":
			w.Header().Set("Content-Type", "application/x-mpegurl")
			http.ServeContent(w, r, "", time.Time{}, strings.NewReader(playlist))
		case "/plain":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "\xEF\xBB\xBF"+playlist)
		case "/video":
			w.Header().Set("Content-Type", "video/mp2t")
			_, _ = io.WriteString(w, "#EXTM3U not really")
		}
	}))
	defer origin.Close()
	h := newMediaHarness(t)
	rewritten := func(name, body string) {
		t.Helper()
		if strings.Contains(body, "https://cdn.test/") || !strings.Contains(body, "http://127.0.0.1:"+strconv.Itoa(h.port)+"/m/") {
			t.Fatalf("%s: playlist not rewritten:\n%s", name, body)
		}
	}

	_, local := h.register(origin.URL+"/gz", nil)
	resp, body := h.get(local, map[string]string{"Accept-Encoding": "gzip"})
	if resp.StatusCode != 200 || gotAE != "identity" {
		t.Fatalf("gz: status %d, origin saw Accept-Encoding %q", resp.StatusCode, gotAE)
	}
	if resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("gz: Content-Encoding %q kept on decoded body", resp.Header.Get("Content-Encoding"))
	}
	rewritten("gz", body)

	_, local = h.register(origin.URL+"/br", nil)
	if resp, _ := h.get(local, nil); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("br: undecodable playlist passed through with %d", resp.StatusCode)
	}

	_, local = h.register(origin.URL+"/range", nil)
	resp, body = h.get(local, map[string]string{"Range": "bytes=0-40"})
	if resp.StatusCode != 200 || resp.Header.Get("Content-Range") != "" {
		t.Fatalf("range: status %d Content-Range %q", resp.StatusCode, resp.Header.Get("Content-Range"))
	}
	rewritten("range", body)

	_, local = h.register(origin.URL+"/plain", nil)
	_, body = h.get(local, nil)
	rewritten("plain", body)

	_, local = h.register(origin.URL+"/video", nil)
	if _, body = h.get(local, nil); body != "#EXTM3U not really" {
		t.Fatalf("video passed through altered: %q", body)
	}
}

func TestMediaCookiesNotCarriedAcrossRedirects(t *testing.T) {
	var gotOther string
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached, gotOther = true, r.Header.Get("Cookie")
		_, _ = io.WriteString(w, "segment")
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+"/seg.ts", http.StatusFound)
	}))
	defer origin.Close()
	h := newMediaHarness(t)
	_, local := h.register(origin.URL+"/seg.ts", []mediaCookie{{Name: "session", Value: "s3cr3t", Domain: "127.0.0.1"}})
	if resp, body := h.get(local, nil); resp.StatusCode != 200 || body != "segment" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if !reached || gotOther != "" {
		t.Fatalf("redirect target reached=%v cookie %q", reached, gotOther)
	}
}

func TestParseMediaCookies(t *testing.T) {
	cs := parseMediaCookies(`[{"name":"a","value":"1","domain":".x.test","path":"/","secure":true,"expires":0}]`)
	if len(cs) != 1 || cs[0].Name != "a" || !cs[0].Secure || cs[0].Domain != ".x.test" {
		t.Fatalf("%+v", cs)
	}
	for _, bad := range []string{"", "session=1", "{", `{"name":"a"}`} {
		if parseMediaCookies(bad) != nil {
			t.Fatalf("%q parsed", bad)
		}
	}
}
