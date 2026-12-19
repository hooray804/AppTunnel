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

// TunnelConfig represents a validated WireGuard .conf profile.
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

// ParseTunnelConfig parses and validates a standard WireGuard INI configuration.
func ParseTunnelConfig(raw string) (*TunnelConfig, error) {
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
				cfg.MTU = n
			case "listenport", "table":
				// Ignored for userspace app-local tunnel.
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
		// Default to Cloudflare DNS inside tunnel if omitted.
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

	hasDefaultV4 := false
	for _, pfx := range cfg.AllowedIPs {
		if pfx.Bits() == 0 && pfx.Addr().Is4() {
			hasDefaultV4 = true
			break
		}
	}
	if !hasDefaultV4 {
		return nil, errors.New("Peer.AllowedIPs must include 0.0.0.0/0")
	}
	return cfg, nil
}

// ToUAPI formats the WireGuard UAPI configuration string for wireguard-go.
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

// SafeSummary returns non-secret metadata suitable for displaying in UI.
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
	}
}
