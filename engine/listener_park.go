package main

import (
	"net"
	"time"
)

const parkPollInterval = 200 * time.Millisecond

// parkedListener keeps ownership of the reserved loopback port while the
// engine is not running (e.g. the first start failed because the endpoint
// could not be resolved yet). Releasing the port instead would let another
// process bind it and receive the host app's proxied traffic, because the
// app's proxy configuration is fixed for the whole launch. Connections that
// arrive while parked are reset immediately so clients fail fast instead of
// hanging in the accept backlog.
type parkedListener struct {
	ln     *net.TCPListener
	stop   chan struct{}
	done   chan struct{}
	broken bool // written before done is closed
}

func parkListener(ln net.Listener) *parkedListener {
	tl, ok := ln.(*net.TCPListener)
	if !ok {
		_ = ln.Close()
		return nil
	}
	p := &parkedListener{ln: tl, stop: make(chan struct{}), done: make(chan struct{})}
	go p.run()
	return p
}

func (p *parkedListener) run() {
	defer close(p.done)
	for {
		select {
		case <-p.stop:
			return
		default:
		}
		_ = p.ln.SetDeadline(time.Now().Add(parkPollInterval))
		c, err := p.ln.AcceptTCP()
		if err != nil {
			if isTransientAcceptErr(err) {
				if !isTimeoutErr(err) {
					time.Sleep(25 * time.Millisecond)
				}
				continue
			}
			// The socket itself is gone (e.g. reclaimed while suspended).
			p.broken = true
			_ = p.ln.Close()
			return
		}
		_ = c.SetLinger(0) // send RST rather than a graceful FIN
		_ = c.Close()
	}
}

// take stops the parking loop and returns the listener ready for a real
// accept loop, or nil if the socket broke while parked.
func (p *parkedListener) take() net.Listener {
	close(p.stop)
	<-p.done
	if p.broken {
		return nil
	}
	_ = p.ln.SetDeadline(time.Time{})
	return p.ln
}

// release closes the parked listener for good.
func (p *parkedListener) release() {
	if ln := p.take(); ln != nil {
		_ = ln.Close()
	}
}
