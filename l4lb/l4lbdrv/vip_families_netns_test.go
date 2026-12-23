//go:build linux

package l4lbdrv

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestL4LBVIPFamilies: a client reaches a node through the l4lb over TCP and UDP, on
// the IPv4 and on the IPv6 VIP, with both VIPs on the node (as netagent puts them),
// and gets its answer from the VIP. The upload is of full-size segments, which do not
// fit the l4lb's MTU once encapsulated: it completes only if the l4lb tells the
// client so, in the VIP's family. Gated as newDSRNet says.
func TestL4LBVIPFamilies(t *testing.T) {
	const port, size, mtu = 8443, 1 << 20, 1500
	d := newDSRNet(t, mtu, dsrVIP, dsrVIPv6)
	lb := d.balancer(protoPort{syscall.IPPROTO_TCP, port}, protoPort{syscall.IPPROTO_UDP, port})

	for _, vip := range []netip.Addr{dsrVIP, dsrVIPv6} {
		at := netip.AddrPortFrom(vip, port)
		var ln net.Listener
		var pc, uc net.PacketConn
		var err error
		d.in(d.node, func() {
			ln, err = net.Listen("tcp", at.String())
			if err == nil {
				pc, err = net.ListenPacket("udp", at.String())
			}
		})
		if err != nil {
			t.Errorf("%s is not on the node: %v", vip, err)
			continue
		}
		defer ln.Close()
		defer pc.Close()
		go func() { // answers a datagram with itself
			b := make([]byte, 2048)
			for {
				n, from, err := pc.ReadFrom(b)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(b[:n], from)
			}
		}()
		go func() { // answers an upload with its length
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(15 * time.Second))
					n, _ := io.Copy(io.Discard, c)
					fmt.Fprint(c, n)
				}()
			}
		}()
		// check runs f and, when it fails, says how far the packets got.
		check := func(what string, f func() error) {
			t.Helper()
			before, err := lb.GetCounters()
			d.must(err)
			c0 := *before
			err = f()
			after, cerr := lb.GetCounters()
			d.must(cerr)
			counts := fmt.Sprintf("l4lb: received %d for the VIP, %d routed, %d answered as too big",
				after.RxPacketTotal-c0.RxPacketTotal, after.PortRouteForwardTotal-c0.PortRouteForwardTotal, after.MtuExceededTotal-c0.MtuExceededTotal)
			if err != nil {
				t.Errorf("%s %s: %v\n%s\nnode:%s", vip, what, err, counts, d.nodeState())
				return
			}
			t.Logf("%s %s: ok (%s)", vip, what, counts)
		}

		check("UDP", func() error {
			d.in(d.client, func() { uc, err = net.ListenPacket("udp", ":0") })
			if err != nil {
				return err
			}
			defer uc.Close()
			_ = uc.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := uc.WriteTo([]byte("ping"), net.UDPAddrFromAddrPort(at)); err != nil {
				return err
			}
			b := make([]byte, 64)
			n, from, err := uc.ReadFrom(b)
			if err != nil {
				return err
			}
			if a := from.(*net.UDPAddr).AddrPort(); !bytes.Equal(b[:n], []byte("ping")) || netip.AddrPortFrom(a.Addr().Unmap(), a.Port()) != at {
				return fmt.Errorf("got %q from %v", b[:n], from)
			}
			return nil
		})
		check("TCP upload", func() error {
			var fd int
			d.in(d.client, func() { fd, err = dialHere(at, 3*time.Second) })
			if err != nil {
				return err
			}
			c, err := connOf(fd)
			if err != nil {
				return err
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if n, err := c.Write(make([]byte, size)); err != nil {
				return fmt.Errorf("upload stopped after %d bytes: %w", n, err)
			}
			if err := c.CloseWrite(); err != nil {
				return err
			}
			got, err := io.ReadAll(c)
			if err != nil {
				return fmt.Errorf("no answer to the upload: %w", err)
			}
			if string(got) != fmt.Sprint(size) {
				return fmt.Errorf("the node got %s bytes, want %d", got, size)
			}
			var pmtu uint32
			raw, err := c.SyscallConn()
			if err != nil {
				return err
			}
			if cerr := raw.Control(func(fd uintptr) {
				var info *unix.TCPInfo
				if info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
					pmtu = info.Pmtu
				}
			}); cerr != nil {
				return cerr
			}
			if err != nil {
				return err
			}
			if pmtu != mtu-20 {
				return fmt.Errorf("the client's path MTU is %d, want %d (the encapsulation takes 20)", pmtu, mtu-20)
			}
			return nil
		})
	}
}

// dialHere connects a TCP socket made on this thread, so in the netns it is in: a
// net.Dialer with a timeout may dial on another one.
func dialHere(to netip.AddrPort, timeout time.Duration) (int, error) {
	family, sa := unix.AF_INET6, unix.Sockaddr(&unix.SockaddrInet6{Port: int(to.Port()), Addr: to.Addr().As16()})
	if to.Addr().Is4() {
		family, sa = unix.AF_INET, &unix.SockaddrInet4{Port: int(to.Port()), Addr: to.Addr().As4()}
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	tv := unix.NsecToTimeval(timeout.Nanoseconds())
	// The send timeout bounds connect(2) too (socket(7)).
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if err := unix.Connect(fd, sa); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("connect: %w", err)
	}
	return fd, nil
}

// connOf makes fd (which it takes over) a net connection.
func connOf(fd int) (*net.TCPConn, error) {
	f := os.NewFile(uintptr(fd), "tcp")
	defer f.Close()
	c, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}
