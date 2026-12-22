package main

import (
	"bufio"
	"encoding/base64"
	"net"
	"strings"
	"testing"
)

func sampleValidConf() string {
	priv := base64.StdEncoding.EncodeToString(make([]byte, 32))
	pub := base64.StdEncoding.EncodeToString(make([]byte, 32))
	return "[Interface]\n" +
		"PrivateKey = " + priv + "\n" +
		"Address = 10.66.0.2/32\n" +
		"DNS = 1.1.1.1\n" +
		"MTU = 1280\n\n" +
		"[Peer]\n" +
		"PublicKey = " + pub + "\n" +
		"Endpoint = 198.51.100.10:51820\n" +
		"AllowedIPs = 0.0.0.0/0\n" +
		"PersistentKeepalive = 25\n"
}

func TestParseTunnelConfigValid(t *testing.T) {
	cfg, err := ParseTunnelConfig(sampleValidConf())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.MTU != 1280 || cfg.EndpointPort != 51820 || cfg.Keepalive != 25 {
		t.Fatalf("unexpected parsed fields: %+v", cfg)
	}
	summary := cfg.SafeSummary()
	if summary["endpoint"] != "198.51.100.10:51820" {
		t.Fatalf("unexpected summary endpoint: %v", summary["endpoint"])
	}
}

func TestParseTunnelConfigRejectsShellHooks(t *testing.T) {
	bad := sampleValidConf()
	bad = strings.Replace(bad, "MTU = 1280", "PostUp = echo pwned", 1)
	if _, err := ParseTunnelConfig(bad); err == nil {
		t.Fatal("expected shell hook to be rejected")
	}
}

func TestParseTunnelConfigRequiresDefaultRoute(t *testing.T) {
	bad := strings.Replace(sampleValidConf(), "0.0.0.0/0", "10.0.0.0/8", 1)
	if _, err := ParseTunnelConfig(bad); err == nil {
		t.Fatal("expected non-default AllowedIPs to be rejected")
	}
}

func TestSOCKS5RejectsNoAuth(t *testing.T) {
	tun := &Tunnel{user: []byte("u"), pass: []byte("p")}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan struct{})
	go func() {
		tun.handleSOCKS5(c1, bufio.NewReader(c1), true)
		close(done)
	}()

	// Offer only method 0x00 (no auth)
	if _, err := c2.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := c2.Read(resp); err != nil {
		t.Fatal(err)
	}
	if resp[0] != 0x05 || resp[1] != 0xFF {
		t.Fatalf("expected 05 FF rejection, got %x", resp)
	}
	<-done
	if tun.stats.authFail.Load() != 1 {
		t.Fatalf("expected authFail=1, got %d", tun.stats.authFail.Load())
	}
}

func TestHTTPConnectRejectsMissingAuth(t *testing.T) {
	tun := &Tunnel{user: []byte("u"), pass: []byte("p")}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan struct{})
	go func() {
		tun.handleHTTPConnect(c1, bufio.NewReader(c1), true)
		close(done)
	}()

	_, _ = c2.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
	line, err := bufio.NewReader(c2).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, "407") {
		t.Fatalf("expected 407 Proxy Authentication Required, got %q", line)
	}
	<-done
}

func TestRoutesIPv6(t *testing.T) {
	for _, tc := range []struct {
		address, allowed string
		want             bool
	}{
		{"10.0.0.2/32", "0.0.0.0/0", false},
		{"10.0.0.2/32", "0.0.0.0/0, ::/0", false}, // routed, but no source address
		{"10.0.0.2/32, fd00::2/128", "0.0.0.0/0", false},
		{"10.0.0.2/32, fd00::2/128", "", false}, // default AllowedIPs is IPv4 only
		{"10.0.0.2/32, fd00::2/128", "0.0.0.0/0, ::/0", true},
		{"10.0.0.2/32, fd00::2/128", "0.0.0.0/0, 2001:db8:1::/48", true}, // partial: never refuse
		{"fd00::2/128", "::/0", true},
	} {
		conf := strings.Replace(sampleValidConf(), "Address = ", "Address = "+tc.address+"\n#", 1)
		conf = strings.Replace(conf, "AllowedIPs = ", "#", 1)
		if tc.allowed != "" {
			conf += "\nAllowedIPs = " + tc.allowed + "\n"
		}
		cfg, err := ParseTunnelConfig(conf)
		if err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		if got := cfg.RoutesIPv6(); got != tc.want {
			t.Errorf("%+v: RoutesIPv6 = %v (addrs %v, allowed %v)", tc, got, cfg.LocalAddrs, cfg.AllowedIPs)
		}
		if cfg.SafeSummary()["routesIPv6"] != tc.want {
			t.Errorf("%+v: summary does not carry routesIPv6", tc)
		}
	}
}

func TestMTUIsCappedNotRejected(t *testing.T) {
	for in, want := range map[string]int{"1280": 1280, "1420": 1420, "1500": 1500, "1501": 1500, "9000": 1500, "65535": 1500} {
		cfg, err := ParseTunnelConfig(strings.Replace(sampleValidConf(), "MTU = 1280", "MTU = "+in, 1))
		if err != nil {
			t.Fatalf("MTU %s: %v", in, err)
		}
		if cfg.MTU != want || cfg.SafeSummary()["mtu"] != want {
			t.Errorf("MTU %s: got %d, want %d", in, cfg.MTU, want)
		}
	}
	for _, in := range []string{"1279", "0", "-1", "65536", "abc"} {
		if _, err := ParseTunnelConfig(strings.Replace(sampleValidConf(), "MTU = 1280", "MTU = "+in, 1)); err == nil {
			t.Errorf("MTU %s must still be rejected", in)
		}
	}
}
