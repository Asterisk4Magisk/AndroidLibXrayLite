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
)

const udpIdleTimeout = time.Minute

var udpActivityEpoch = time.Now()

// UDPHub separates the original flows sharing a local bridge socket.
type UDPHub struct {
	mu     sync.Mutex
	flows  map[Header]*UDPConn
	closed bool
	write  func([]byte) (int, error)
	token  string
	accept func(*UDPConn)
}

func NewUDP(write func([]byte) (int, error), token string, accept func(*UDPConn)) *UDPHub {
	return &UDPHub{
		flows:  make(map[Header]*UDPConn),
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
	c := s.flows[h]
	created := c == nil
	if c == nil {
		c = &UDPConn{
			Header:  h,
			hub:     s,
			packets: make(chan *buf.Buffer, 64),
			done:    make(chan struct{}),
		}
		s.flows[h] = c
	}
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
	defer s.mu.Unlock()
	s.closed = true
	for _, c := range s.flows {
		c.closeLocked()
	}
	clear(s.flows)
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
	return c.WriteFromBuffer(b, source, nil)
}

// WriteFromBuffer uses prepend when the payload has writable headroom.
func (c *UDPConn) WriteFromBuffer(b []byte, source netip.AddrPort, prepend func(int32) []byte) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	var header [MaxHeader]byte
	n, err := c.Header.Reverse(source).MarshalTo(header[:], c.hub.token)
	if err != nil {
		return 0, err
	}
	var packet []byte
	if prepend != nil {
		packet = prepend(int32(n))
	}
	if packet == nil {
		packet = bytespool.Alloc(int32(n + len(b)))
		defer bytespool.Free(packet)
		copy(packet[n:], b)
	}
	copy(packet, header[:n])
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
	if c.hub.flows[c.Header] == c {
		delete(c.hub.flows, c.Header)
	}
	return nil
}
