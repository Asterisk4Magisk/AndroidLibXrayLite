// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

package flowmeta

import (
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
	xnet "github.com/xtls/xray-core/common/net"
)

const udpIdleTimeout = time.Minute

var udpActivityEpoch = time.Now()

type udpClient struct {
	source netip.AddrPort
	uid    uint32
}

// Each hub belongs to one relay. Each authenticated client gets one SOCKS-style
// association, with the destination carried on each datagram.
type UDPHub struct {
	mu     sync.Mutex
	flows  map[udpClient]*UDPConn
	closed bool
	write  func([]byte) (int, error)
	token  string
	accept func(*UDPConn)
}

func NewUDP(write func([]byte) (int, error), token string, accept func(*UDPConn)) *UDPHub {
	return &UDPHub{
		flows:  make(map[udpClient]*UDPConn),
		write:  write,
		token:  token,
		accept: accept,
	}
}

// Feed takes ownership of packet, including when it rejects the datagram.
func (s *UDPHub) Feed(packet *buf.Buffer) error {
	h, n, err := Parse(packet.Bytes(), s.token, true)
	if err != nil {
		packet.Release()
		return err
	}
	packet.Advance(int32(n))
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		packet.Release()
		return net.ErrClosed
	}
	if packet.IsEmpty() || packet.Len() > buf.Size {
		// The pipe skips empty datagrams. A shorter IPv4 header must not raise the payload limit.
		s.mu.Unlock()
		packet.Release()
		return nil
	}
	key := udpClient{h.Source, h.UID}
	c := s.flows[key]
	created := c == nil
	if c == nil {
		c = &UDPConn{
			Header:  h,
			hub:     s,
			packets: make(chan *buf.Buffer, 64),
			done:    make(chan struct{}),
		}
		s.flows[key] = c
	}
	// Native outbounds may rewrite the destination in place.
	target := udpDestination(h.Destination)
	packet.UDP = &target
	// Keep enqueue and close serialized; payload storage belongs to the reader.
	select {
	case c.packets <- packet:
		packet = nil
	default:
	}
	s.mu.Unlock()
	packet.Release()
	if created {
		go func() {
			defer c.Close()
			s.accept(c)
		}()
	}
	return nil
}

func (s *UDPHub) Close() {
	s.mu.Lock()
	s.closed = true
	for _, c := range s.flows {
		c.closeLocked()
	}
	clear(s.flows)
	s.mu.Unlock()
}

func udpDestination(peer netip.AddrPort) xnet.Destination {
	return xnet.UDPDestination(xnet.IPAddress(peer.Addr().AsSlice()), xnet.Port(peer.Port()))
}

type UDPConn struct {
	Header       Header
	hub          *UDPHub
	packets      chan *buf.Buffer
	done         chan struct{}
	once         sync.Once
	readTimer    *time.Timer // Only the packet reader uses this timer.
	lastDownlink atomic.Int64
}

// ReadPacket transfers ownership of a complete datagram to its caller.
func (c *UDPConn) ReadPacket() (*buf.Buffer, error) {
	select {
	case <-c.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case packet := <-c.packets:
		return packet, nil
	default:
	}
	if c.readTimer == nil {
		c.readTimer = time.NewTimer(udpIdleTimeout)
	} else {
		c.readTimer.Reset(udpIdleTimeout)
	}
	defer c.readTimer.Stop()
	for {
		select {
		case <-c.done:
			return nil, net.ErrClosed
		case <-c.readTimer.C:
			// Only the reader reschedules the timer, including during a downlink-only flow.
			idle := time.Since(udpActivityEpoch) - time.Duration(c.lastDownlink.Load())
			if idle >= udpIdleTimeout {
				return nil, os.ErrDeadlineExceeded
			}
			c.readTimer.Reset(udpIdleTimeout - idle)
		case packet := <-c.packets:
			return packet, nil
		}
	}
}

func (c *UDPConn) Write(b []byte) (int, error) { return c.WriteFrom(b, c.Header.Destination) }

func (c *UDPConn) WriteFrom(b []byte, source netip.AddrPort) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	packet := bytespool.Alloc(int32(MaxHeader + len(b)))
	defer bytespool.Free(packet)
	n, err := c.Header.Reverse(source).MarshalTo(packet, c.hub.token)
	if err != nil {
		return 0, err
	}
	copy(packet[n:], b)
	if _, err = c.hub.write(packet[:n+len(b)]); err != nil {
		return 0, err
	}
	c.lastDownlink.Store(time.Since(udpActivityEpoch).Nanoseconds())
	return len(b), nil
}

func (c *UDPConn) closeLocked() {
	c.once.Do(func() { close(c.done) })
	for {
		select {
		case packet := <-c.packets:
			packet.Release()
		default:
			return
		}
	}
}

func (c *UDPConn) Close() error {
	c.hub.mu.Lock()
	defer c.hub.mu.Unlock()
	c.closeLocked()
	key := udpClient{c.Header.Source, c.Header.UID}
	if c.hub.flows[key] == c {
		delete(c.hub.flows, key)
	}
	return nil
}
