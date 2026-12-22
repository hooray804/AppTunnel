package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

type TunnelConfig struct {
	PrivateKeyHex   string
	PublicKeyHex    string
	PresharedKeyHex string

	LocalAddrs []netip.Addr
	DNSServers []netip.Addr
	AllowedIPs []netip.Prefix

	EndpointHost string
	EndpointPort int
	MTU          int
	Keepalive    int
}

// maxTunnelMTU caps the configured MTU. wireguard-go's iOS build uses
// 1700-byte packet buffers, so larger packets were cut short and every
// connection stalled once it sent a full-sized one. A larger value is
// lowered instead of rejected: rejecting it would turn a stored profile that
// used to start into one that does not.
const maxTunnelMTU = 1500

func decodeWGKeyHex(raw string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(b) != 32 {
		return "", errors.New("must be a valid 32-byte base64 WireGuard key")
	}
	return hex.EncodeToString(b), nil
}

func splitCSV(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func ParseTunnelConfig(raw string) (*TunnelConfig, error) {
	raw = strings.TrimPrefix(raw, "\ufeff")
	if len(raw) == 0 || len(raw) > 64*1024 {
		return nil, errors.New("configuration is empty or too large")
	}

	cfg := &TunnelConfig{MTU: 1280}
	section := ""
	peerCount := 0

	for lineNo, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch name {
			case "interface":
				section = "interface"
			case "peer":
				peerCount++
				if peerCount > 1 {
					return nil, errors.New("only a single [Peer] section is supported")
				}
				section = "peer"
			default:
				return nil, fmt.Errorf("line %d: unsupported section [%s]", lineNo+1, name)
			}
			continue
		}

		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", lineNo+1)
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				h, err := decodeWGKeyHex(val)
				if err != nil {
					return nil, fmt.Errorf("PrivateKey: %w", err)
				}
				cfg.PrivateKeyHex = h
			case "address":
				for _, item := range splitCSV(val) {
					if pfx, err := netip.ParsePrefix(item); err == nil {
						cfg.LocalAddrs = append(cfg.LocalAddrs, pfx.Addr().Unmap())
					} else if addr, err2 := netip.ParseAddr(item); err2 == nil {
						cfg.LocalAddrs = append(cfg.LocalAddrs, addr.Unmap())
					} else {
						return nil, fmt.Errorf("invalid Address entry: %q", item)
					}
				}
			case "dns":
				for _, item := range splitCSV(val) {
					if addr, err := netip.ParseAddr(item); err == nil {
						cfg.DNSServers = append(cfg.DNSServers, addr.Unmap())
					}
				}
			case "mtu":
				n, err := strconv.Atoi(val)
				if err != nil || n < 1280 || n > 65535 {
					return nil, errors.New("MTU must be between 1280 and 65535")
				}
				cfg.MTU = min(n, maxTunnelMTU)
			case "preup", "postup", "predown", "postdown":
				return nil, fmt.Errorf("shell hook %q is not permitted", key)
			}
		case "peer":
			switch key {
			case "publickey":
				h, err := decodeWGKeyHex(val)
				if err != nil {
					return nil, fmt.Errorf("PublicKey: %w", err)
				}
				cfg.PublicKeyHex = h
			case "presharedkey":
				h, err := decodeWGKeyHex(val)
				if err != nil {
					return nil, fmt.Errorf("PresharedKey: %w", err)
				}
				cfg.PresharedKeyHex = h
			case "endpoint":
				host, portStr, err := net.SplitHostPort(val)
				if err != nil {
					return nil, errors.New("Endpoint must be host:port")
				}
				port, err := strconv.Atoi(portStr)
				if err != nil || port < 1 || port > 65535 || host == "" {
					return nil, errors.New("Endpoint has an invalid host or port")
				}
				cfg.EndpointHost = host
				cfg.EndpointPort = port
			case "allowedips":
				for _, item := range splitCSV(val) {
					pfx, err := netip.ParsePrefix(item)
					if err != nil {
						return nil, fmt.Errorf("invalid AllowedIPs CIDR: %q", item)
					}
					cfg.AllowedIPs = append(cfg.AllowedIPs, pfx)
				}
			case "persistentkeepalive":
				if strings.EqualFold(val, "off") {
					cfg.Keepalive = 0
					continue
				}
				n, err := strconv.Atoi(val)
				if err != nil || n < 0 || n > 65535 {
					return nil, errors.New("PersistentKeepalive must be 0..65535")
				}
				cfg.Keepalive = n
			}
		default:
			return nil, fmt.Errorf("line %d: key outside [Interface] or [Peer]", lineNo+1)
		}
	}

	if cfg.PrivateKeyHex == "" {
		return nil, errors.New("missing Interface.PrivateKey")
	}
	if len(cfg.LocalAddrs) == 0 {
		return nil, errors.New("missing Interface.Address")
	}
	if len(cfg.DNSServers) == 0 {
		cfg.DNSServers = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	if cfg.PublicKeyHex == "" {
		return nil, errors.New("missing Peer.PublicKey")
	}
	if cfg.EndpointHost == "" || cfg.EndpointPort == 0 {
		return nil, errors.New("missing Peer.Endpoint")
	}
	if len(cfg.AllowedIPs) == 0 {
		cfg.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	}

	hasDefault := false
	for _, pfx := range cfg.AllowedIPs {
		if pfx.Bits() == 0 {
			hasDefault = true
			break
		}
	}
	if !hasDefault {
		return nil, errors.New("Peer.AllowedIPs must include a default route (0.0.0.0/0 or ::/0)")
	}
	return cfg, nil
}

// RoutesIPv6 reports whether the tunnel can carry any IPv6 at all: it needs
// an IPv6 address of its own and at least one IPv6 AllowedIPs prefix
// (WireGuard drops packets no peer is allowed). A partial IPv6 route counts:
// the caller must not refuse destinations that may work.
func (c *TunnelConfig) RoutesIPv6() bool {
	hasAddr := false
	for _, a := range c.LocalAddrs {
		if a.Is6() {
			hasAddr = true
			break
		}
	}
	if !hasAddr {
		return false
	}
	for _, pfx := range c.AllowedIPs {
		if pfx.Addr().Is6() {
			return true
		}
	}
	return false
}

func (c *TunnelConfig) ToUAPI(resolvedEndpoint netip.AddrPort) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", c.PrivateKeyHex)
	fmt.Fprintf(&b, "public_key=%s\n", c.PublicKeyHex)
	if c.PresharedKeyHex != "" {
		fmt.Fprintf(&b, "preshared_key=%s\n", c.PresharedKeyHex)
	}
	fmt.Fprintf(&b, "endpoint=%s\n", resolvedEndpoint.String())
	for _, pfx := range c.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", pfx.String())
	}
	if c.Keepalive > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", c.Keepalive)
	}
	return b.String()
}

func (c *TunnelConfig) SafeSummary() map[string]any {
	addrs := make([]string, len(c.LocalAddrs))
	for i, a := range c.LocalAddrs {
		addrs[i] = a.String()
	}
	dns := make([]string, len(c.DNSServers))
	for i, d := range c.DNSServers {
		dns[i] = d.String()
	}
	_, isIP := netip.ParseAddr(c.EndpointHost)
	return map[string]any{
		"ok":               true,
		"endpoint":         net.JoinHostPort(c.EndpointHost, strconv.Itoa(c.EndpointPort)),
		"endpointIsDomain": isIP != nil,
		"addresses":        addrs,
		"dns":              dns,
		"mtu":              c.MTU,
		"keepalive":        c.Keepalive,
		"hasPresharedKey":  c.PresharedKeyHex != "",
		"routesIPv6":       c.RoutesIPv6(),
	}
}
