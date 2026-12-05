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
	// One authenticated tuple per relay, protected by mu.
	lastHeader  Header
	lastFlow    *UDPConn
	lastTarget  xnet.Destination
	queuedBytes atomic.Int64
	peakBytes   int64
	peakDepth   int
	drops       uint64
	write       func([]byte) (int, error)
	token       string
	accept      func(*UDPConn)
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
	c := s.lastFlow
	hit := c != nil && s.lastHeader == h
	created := false
	if !hit {
		key := udpClient{h.Source, h.UID}
		c = s.flows[key]
		if c == nil {
			created = true
			c = &UDPConn{
				Header:  h,
				hub:     s,
				packets: make(chan *buf.Buffer, 64),
				done:    make(chan struct{}),
			}
			s.flows[key] = c
		}
	}
	// Only Feed sends, under mu. Readers can only free space between
	// this check and the enqueue below.
	depth := len(c.packets)
	if depth == cap(c.packets) {
		s.drops++
		s.mu.Unlock()
		packet.Release()
		return nil
	}
	// The bridge header pushes an 8 KiB read into the 16 KiB pool.
	// For a backlog, move the compact backing store into the owned Buffer.
	if depth >= 8 && packet.Cap() > buf.Size && packet.Len() <= buf.Size/2 {
		compact := buf.NewWithSize(packet.Len())
		_, _ = compact.Write(packet.Bytes())
		packet.Release()
		*packet = *compact
	}
	if !hit {
		s.lastFlow = c
		s.lastHeader = h
		s.lastTarget = udpDestination(h.Destination)
	}
	// Native outbounds may rewrite a packet's destination in place.
	target := s.lastTarget
	packet.UDP = &target
	used := s.queuedBytes.Add(int64(packet.Cap()))
	s.peakDepth = max(s.peakDepth, depth+1)
	s.peakBytes = max(s.peakBytes, used)
	c.packets <- packet
	s.mu.Unlock()
	if created {
		go func() {
			defer c.Close()
			s.accept(c)
		}()
	}
	return nil
}

// QueueStats reports peak depth per flow and aggregate backing bytes per relay.
func (s *UDPHub) QueueStats() (peakDepth int, peakBytes int64, drops uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.peakDepth, s.peakBytes, s.drops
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
		c.hub.queuedBytes.Add(-int64(packet.Cap()))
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
			c.hub.queuedBytes.Add(-int64(packet.Cap()))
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
	if c.hub.lastFlow == c {
		c.hub.lastFlow = nil
	}
	c.once.Do(func() { close(c.done) })
	for {
		select {
		case packet := <-c.packets:
			c.hub.queuedBytes.Add(-int64(packet.Cap()))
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
