// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

package flowmeta

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	xnet "github.com/xtls/xray-core/common/net"
)

var errAmbiguousOwner = errors.New("ambiguous socket owner")

// FindUID selects procfs only on Android before API 29. Newer systems use
// socket diagnostics and return its errors without retrying through procfs.
func FindUID(network, source string, sourcePort uint16, destination string, destinationPort uint16) (int, error) {
	if network != "tcp" && network != "udp" {
		return -1, errors.New("invalid network")
	}
	src, e := netip.ParseAddr(source)
	if e != nil {
		return -1, e
	}
	dst, e := netip.ParseAddr(destination)
	if e != nil {
		return -1, e
	}
	// A wildcard UDP socket can only own traffic originating on this device.
	// Forwarded hotspot clients may use the same port as a local application.
	if !localSource(src) {
		return -1, xnet.ErrNotLocal
	}
	sourceAddr := netip.AddrPortFrom(src.Unmap(), sourcePort)
	destinationAddr := netip.AddrPortFrom(dst.Unmap(), destinationPort)
	if androidAPILevel > 0 && androidAPILevel < 29 {
		return findUIDInTables(network, sourceAddr, destinationAddr, func(path string) (io.ReadCloser, error) {
			return os.Open(path)
		})
	}
	uid, _, err := FindSocket(network, sourceAddr, destinationAddr)
	if errors.Is(err, os.ErrNotExist) {
		return -1, xnet.ErrProcessNotFound
	}
	if err != nil {
		return -1, err
	}
	return int(uid), nil
}

func findUIDInTables(network string, source, destination netip.AddrPort, open func(string) (io.ReadCloser, error)) (int, error) {
	found := -1
	var lookupErr error = xnet.ErrProcessNotFound
	for _, suffix := range []string{"", "6"} {
		f, e := open("/proc/net/" + network + suffix)
		if e != nil {
			if !errors.Is(e, os.ErrNotExist) {
				lookupErr = e
			}
			continue
		}
		uid, e := readUID(f, network, source, destination)
		f.Close()
		switch e {
		case errAmbiguousOwner:
			return -1, e
		case xnet.ErrProcessNotFound:
			continue
		case nil:
			if found >= 0 && found != uid {
				return -1, errAmbiguousOwner
			}
			found = uid
		default:
			lookupErr = e
		}
	}
	if found >= 0 {
		return found, nil
	}
	return -1, lookupErr
}

func procAddress(text string) (netip.AddrPort, error) {
	ipText, portText, ok := strings.Cut(text, ":")
	if !ok {
		return netip.AddrPort{}, errors.New("invalid proc address")
	}
	b, e := hex.DecodeString(ipText)
	if e != nil {
		return netip.AddrPort{}, e
	}
	if len(b) != 4 && len(b) != 16 {
		return netip.AddrPort{}, errors.New("invalid proc IP")
	}
	for i := 0; i < len(b); i += 4 {
		v := binary.NativeEndian.Uint32(b[i : i+4])
		binary.BigEndian.PutUint32(b[i:i+4], v)
	}
	ip, _ := netip.AddrFromSlice(b)
	port, e := strconv.ParseUint(portText, 16, 16)
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)), e
}

func readUID(reader io.Reader, network string, source, destination netip.AddrPort) (int, error) {
	scan := bufio.NewScanner(reader)
	found := -1
	for scan.Scan() {
		f := strings.Fields(scan.Text())
		if len(f) < 8 {
			continue
		}
		local, e := procAddress(f[1])
		if e != nil || local.Port() != source.Port() {
			continue
		}
		remote, e := procAddress(f[2])
		if e != nil {
			continue
		}
		if local.Addr() != source.Addr() && !(network == "udp" && local.Addr().IsUnspecified()) {
			continue
		}
		if remote != destination && !(network == "udp" && remote.Addr().IsUnspecified() && remote.Port() == 0) {
			continue
		}
		uid, e := strconv.Atoi(f[7])
		if e != nil || uid < 0 {
			continue
		}
		// Ambiguous shared UDP sockets must not inherit an arbitrary app's identity.
		if found >= 0 && found != uid {
			return -1, errAmbiguousOwner
		}
		found = uid
	}
	if err := scan.Err(); err != nil {
		return -1, err
	}
	if found >= 0 {
		return found, nil
	}
	return -1, xnet.ErrProcessNotFound
}

func localSource(source netip.Addr) bool {
	if source.IsLoopback() {
		return true
	}
	return localAddresses()[source.Unmap()]
}

func readLocalAddresses() map[netip.Addr]bool {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	local := make(map[netip.Addr]bool, len(addresses))
	for _, address := range addresses {
		if network, ok := address.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(network.IP); ok {
				local[ip.Unmap()] = true
			}
		}
	}
	return local
}
