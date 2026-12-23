//go:build linux

package l4lbdrv

import (
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TestL4LBPathMTUDiscovery: a client behind a link with an MTU of 1300 downloads
// over TCP from a node behind the l4lb, on the IPv4 and on the IPv6 VIP, with real
// XDP on veths and the decap that netagent sets up on the node. The replies go
// straight to the client's router (DSR), which answers the full-size ones with
// Fragmentation Needed or Packet Too Big to the VIP; the download completes only if
// that reaches the node's kernel through the l4lb.
//
// Gated as newDSRNet says.
func TestL4LBPathMTUDiscovery(t *testing.T) {
	for _, vip := range []netip.Addr{dsrVIP, dsrVIPv6} {
		t.Run(vip.String(), func(t *testing.T) { testPathMTUDiscovery(t, vip) })
	}
}

func testPathMTUDiscovery(t *testing.T, vip netip.Addr) {
	const linkMTU, port, size = 1300, 8443, 1 << 20
	d := newDSRNet(t, linkMTU, vip)
	must, in := d.must, d.in
	at := net.TCPAddrFromAddrPort(netip.AddrPortFrom(vip, port))
	var ln net.Listener
	var err error
	in(d.node, func() {
		ln, err = net.ListenTCP("tcp", at)
		must(err)
	})
	defer ln.Close()
	lb := d.balancer(protoPort{syscall.IPPROTO_TCP, port})

	type served struct {
		pmtu uint32
		err  error
	}
	done := make(chan served, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- served{err: err}
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := conn.Write(make([]byte, size)); err != nil {
			done <- served{err: err}
			return
		}
		// Wait for the client to close, so that the path MTU is the one the
		// download ended with.
		_, err = io.Copy(io.Discard, conn)
		var s served
		s.err = err
		raw, err := conn.(*net.TCPConn).SyscallConn()
		if err != nil {
			done <- served{err: err}
			return
		}
		_ = raw.Control(func(fd uintptr) {
			info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
			if err != nil {
				s.err = err
				return
			}
			s.pmtu = info.Pmtu
		})
		done <- s
	}()

	var conn net.Conn
	in(d.client, func() {
		// Dialled on this thread (one address, no Happy Eyeballs): it is the one in
		// the client's netns.
		conn, err = net.DialTCP("tcp", nil, at)
		must(err)
	})
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	n, err := io.ReadFull(conn, make([]byte, size))
	forwarded, dropped, cerr := lb.FragNeededCounts()
	must(cerr)
	if err != nil {
		t.Fatalf("the download stopped after %d of %d bytes: %v (path MTU errors: %d forwarded, %d dropped)", n, size, err, forwarded, dropped)
	}
	conn.Close()
	s := <-done
	must(s.err)
	if s.pmtu != linkMTU {
		t.Fatalf("the node's connection has path MTU %d, want %d", s.pmtu, linkMTU)
	}
	if forwarded == 0 || dropped != 0 {
		t.Fatalf("path MTU errors: %d forwarded, %d dropped", forwarded, dropped)
	}
	t.Logf("path MTU %d after %d path MTU errors", s.pmtu, forwarded)
}

// disableTxChecksum turns the checksum offload of a veth off: without it a TCP
// packet leaves with an unfinished checksum, which only a kernel receiver on the
// same host accepts.
func disableTxChecksum(iface string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	val := struct{ cmd, data uint32 }{cmd: unix.ETHTOOL_STXCSUM}
	var ifr struct {
		name [unix.IFNAMSIZ]byte
		data unsafe.Pointer
		_    [16]byte
	}
	copy(ifr.name[:], iface)
	ifr.data = unsafe.Pointer(&val)
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr))); e != 0 {
		return e
	}
	return nil
}
