package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

// happyEyeballsDelay is how long one address attempt runs alone before the
// next address is tried in parallel (RFC 8305 recommends 250 ms; a tunnel
// adds latency, so this is longer).
const happyEyeballsDelay = 1500 * time.Millisecond

// maxDialAddrs bounds how many resolved addresses one connection tries.
const maxDialAddrs = 4

func newNetstackResolver(ns *netstack.Net, cfg *TunnelConfig) *dnsResolver {
	return newDNSResolver(cfg.DNSServers, cfg.LocalAddrs,
		func(ctx context.Context, server netip.AddrPort) (net.Conn, error) {
			return ns.DialUDPAddrPort(netip.AddrPort{}, server)
		},
		func(ctx context.Context, server netip.AddrPort) (net.Conn, error) {
			return ns.DialContextTCPAddrPort(ctx, server)
		})
}

// resolvingDialer resolves hostnames with r and connects through dialAddr,
// racing addresses in a staggered way so that one dead address does not
// consume the whole dial deadline.
func resolvingDialer(r *dnsResolver,
	dialAddr func(ctx context.Context, addr netip.AddrPort) (net.Conn, error),
) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || port == 0 {
			return nil, errors.New("invalid port")
		}
		addrs, err := r.lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(addrs) > maxDialAddrs {
			addrs = addrs[:maxDialAddrs]
		}
		return raceDial(ctx, addrs, uint16(port), dialAddr)
	}
}

func raceDial(ctx context.Context, addrs []netip.Addr, port uint16,
	dialAddr func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)) (net.Conn, error) {
	if len(addrs) == 1 {
		return dialAddr(ctx, netip.AddrPortFrom(addrs[0], port))
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		c   net.Conn
		err error
	}
	results := make(chan result, len(addrs))
	failed := make(chan struct{}, len(addrs))
	started := 0
	start := func() {
		ap := netip.AddrPortFrom(addrs[started], port)
		started++
		go func() {
			c, err := dialAddr(ctx, ap)
			results <- result{c, err}
		}()
	}
	start()

	var firstErr error
	pending := 1
	timer := time.NewTimer(happyEyeballsDelay)
	defer timer.Stop()
	for pending > 0 {
		select {
		case r := <-results:
			pending--
			if r.err == nil {
				cancel() // stop the others
				// Losers that still connect are closed in the background.
				go func(n int) {
					for ; n > 0; n-- {
						if l := <-results; l.c != nil {
							_ = l.c.Close()
						}
					}
				}(pending)
				return r.c, nil
			}
			if firstErr == nil {
				firstErr = r.err
			}
			failed <- struct{}{}
		case <-timer.C:
			failed <- struct{}{}
		}
		// Start the next address after a failure or once the stagger
		// delay passes without an answer.
		select {
		case <-failed:
			if started < len(addrs) && ctx.Err() == nil {
				start()
				pending++
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(happyEyeballsDelay)
			}
		default:
		}
	}
	if firstErr == nil {
		firstErr = ctx.Err()
	}
	return nil, firstErr
}
