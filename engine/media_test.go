package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRewritePlaylist(t *testing.T) {
	base, _ := url.Parse("https://cdn.example.com/hls/master.m3u8?token=abc")
	in := strings.Join([]string{
		"#EXTM3U",
		`#EXT-X-KEY:METHOD=AES-128,URI="key.bin",IV=0x1`,
		`#EXT-X-SESSION-KEY:METHOD=SAMPLE-AES,URI="skd://fairplay/123",KEYFORMAT="com.apple.streamingkeydelivery"`,
		`#EXT-X-MAP:URI="init.mp4"`,
		`#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="a",NAME="en",URI="audio/en.m3u8"`,
		`#EXT-X-STREAM-INF:BANDWIDTH=800000,CODECS="avc1.4d401e"`,
		"v720/index.m3u8",
		"#EXTINF:6.0,",
		"https://other.example.net/seg1.ts",
		`#EXT-X-DATERANGE:ID="x",X-COM-NOTE="URI=\"https://not.an.attr\""`,
		"",
	}, "\n")
	local := func(u *url.URL) string { return "LOCAL[" + u.String() + "]" }
	out := string(rewritePlaylist([]byte(in), base, local))

	want := []string{
		`URI="LOCAL[https://cdn.example.com/hls/key.bin]"`,
		`URI="skd://fairplay/123"`,
		`URI="LOCAL[https://cdn.example.com/hls/init.mp4]"`,
		`URI="LOCAL[https://cdn.example.com/hls/audio/en.m3u8]"`,
		"LOCAL[https://cdn.example.com/hls/v720/index.m3u8]",
		"LOCAL[https://other.example.net/seg1.ts]",
		`BANDWIDTH=800000,CODECS="avc1.4d401e"`,
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("rewritten playlist missing %q\n%s", w, out)
		}
	}
	if strings.Contains(out, "LOCAL[https://not.an.attr") {
		t.Errorf("rewrote a URI= inside another attribute value:\n%s", out)
	}
}

func TestParseMediaPath(t *testing.T) {
	id := strings.Repeat("ab", 16)
	if got, enc, ok := parseMediaPath("/m/" + id + "/aHR0cA"); !ok || got != id || enc != "aHR0cA" {
		t.Fatalf("valid path rejected: %v %q %q", ok, got, enc)
	}
	if _, enc, ok := parseMediaPath("/m/" + id); !ok || enc != "" {
		t.Fatal("bare id rejected")
	}
	for _, bad := range []string{"/x/" + id, "/m/short", "/m/" + strings.Repeat("zz", 16), "/"} {
		if _, _, ok := parseMediaPath(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

// End to end: player -> loopback media proxy -> "tunnel" dialer -> origin.
func TestMediaProxyEndToEnd(t *testing.T) {
	var gotCookie, gotRange, gotEncoding string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hls/master.m3u8":
			gotCookie = r.Header.Get("Cookie")
			gotEncoding = r.Header.Get("Accept-Encoding")
			w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
			_, _ = io.WriteString(w, "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nv/index.m3u8\n")
		case "/hls/v/index.m3u8":
			w.Header().Set("Content-Type", "application/x-mpegURL")
			_, _ = io.WriteString(w, "#EXTM3U\n#EXTINF:6,\nseg0.ts\n#EXT-X-ENDLIST\n")
		case "/hls/v/seg0.ts":
			gotRange = r.Header.Get("Range")
			http.ServeContent(w, r, "seg0.ts", time.Time{}, strings.NewReader("0123456789"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()

	tun, _ := newTestTunnel(t)
	table := newMediaTable()
	var port int
	mp := &mediaProxy{
		table:  table,
		port:   func() int { return port },
		tunnel: func(time.Duration) *Tunnel { return tun },
		wait:   time.Second,
	}
	srv, err := startAuxServer("tcp4", "127.0.0.1", newMediaServer(mp).handle)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	port = srv.port

	originURL, _ := url.Parse(origin.URL + "/hls/master.m3u8")
	id, err := table.register(originURL, []mediaCookie{{Name: "session", Value: "s3cr3t"}})
	if err != nil {
		t.Fatal(err)
	}
	localMaster := mediaLocalURL(port, id, originURL)
	client := &http.Client{Timeout: 5 * time.Second}

	get := func(u string, hdr map[string]string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", u, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	resp, body := get(localMaster, map[string]string{"Accept-Encoding": "gzip"})
	if resp.StatusCode != 200 || gotCookie != "session=s3cr3t" {
		t.Fatalf("master: status %d cookie %q", resp.StatusCode, gotCookie)
	}
	if gotEncoding != "identity" {
		t.Fatalf("origin saw Accept-Encoding %q, want identity", gotEncoding)
	}
	variant := strings.TrimSpace(strings.Split(body, "\n")[2])
	prefix := "http://127.0.0.1:" + strconv.Itoa(port) + "/m/" + id + "/"
	if !strings.HasPrefix(variant, prefix) {
		t.Fatalf("variant not rewritten to the local proxy: %q", variant)
	}
	if resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
		t.Fatalf("Content-Length %q does not match rewritten body %d", resp.Header.Get("Content-Length"), len(body))
	}

	_, media := get(variant, nil)
	seg := ""
	for _, line := range strings.Split(media, "\n") {
		if strings.HasPrefix(line, "http://") {
			seg = line
		}
	}
	if !strings.HasPrefix(seg, prefix) {
		t.Fatalf("segment not rewritten (relative to the variant): %q\n%s", seg, media)
	}

	resp, data := get(seg, map[string]string{"Range": "bytes=2-5"})
	if resp.StatusCode != http.StatusPartialContent || data != "2345" || gotRange != "bytes=2-5" {
		t.Fatalf("range request: status %d body %q origin saw %q", resp.StatusCode, data, gotRange)
	}
	if tun.stats.mediaReqs.Load() != 3 {
		t.Fatalf("expected 3 proxied media requests, got %d", tun.stats.mediaReqs.Load())
	}
	// The watchdog sees the tunnel in use only through counted dials.
	if tun.stats.totalConns.Load() == 0 {
		t.Fatal("media proxy dials were not counted")
	}

	// Unknown ids are refused: not an open proxy for other processes.
	resp, _ = get("http://127.0.0.1:"+strconv.Itoa(port)+"/m/"+strings.Repeat("0", 32)+"/", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown id: status %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("POST", localMaster, nil)
	r2, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: status %d", r2.StatusCode)
	}
}

func TestMediaProxyWithoutTunnelFails(t *testing.T) {
	table := newMediaTable()
	mp := &mediaProxy{table: table, port: func() int { return 1 },
		tunnel: func(time.Duration) *Tunnel { return nil }, wait: time.Millisecond}
	u, _ := url.Parse("https://example.com/a.mp4")
	id, _ := table.register(u, nil)
	rec := httptest.NewRecorder()
	mp.ServeHTTP(rec, httptest.NewRequest("GET", "/m/"+id+"/", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 without a tunnel, got %d", rec.Code)
	}
}

func TestRegisterMediaUsesHostReservedPort(t *testing.T) {
	local, err := registerMedia("https://cdn.example.com/a/b.m3u8?x=1", "", 51234)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(local, "http://127.0.0.1:51234/m/") {
		t.Fatalf("unexpected local URL %q", local)
	}
	id, enc, ok := parseMediaPath(strings.TrimPrefix(local, "http://127.0.0.1:51234"))
	if !ok || mediaRegistry.get(id) == nil || enc == "" {
		t.Fatalf("registration not found for %q", local)
	}
	for _, bad := range []string{"file:///tmp/a.mp4", "ftp://x/y", "notaurl", "https://"} {
		if _, err := registerMedia(bad, "", 51234); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := registerMedia("https://a/b", "", 0); err == nil {
		t.Error("accepted registration without any media port")
	}
}

func TestMediaTableBounded(t *testing.T) {
	mt := newMediaTable()
	u, _ := url.Parse("https://media.test/a.m3u8")
	first, _ := mt.register(u, nil)
	for i := 0; i < mediaTableHardLimit+100; i++ {
		if _, err := mt.register(u, nil); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(mt.m); n > mediaTableHardLimit {
		t.Fatalf("table grew to %d", n)
	}
	if mt.get(first) != nil {
		t.Fatal("oldest entry was kept past the hard limit")
	}
}
