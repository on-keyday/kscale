package speaker

import (
	"fmt"
	"net/netip"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// control sets the protection on the socket before it connects
// (net.Dialer.Control), so that the SYN is already covered. address is the
// peer's. None of the options needs a privilege.
func (p Protection) control(_, address string, rc syscall.RawConn) error {
	if p == (Protection{}) {
		return nil
	}
	peer, err := netip.ParseAddrPort(address)
	if err != nil || !peer.Addr().Is4() {
		return fmt.Errorf("bgp session protection: peer %s is not an IPv4 address", address)
	}
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = p.set(int(fd), peer.Addr()) }); err != nil {
		return err
	}
	return serr
}

func (p Protection) set(fd int, peer netip.Addr) error {
	if p.GTSMHops != 0 {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, 255); err != nil {
			return fmt.Errorf("bgp gtsm: %w", os.NewSyscallError("setsockopt IP_TTL", err))
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MINTTL, p.minTTL()); err != nil {
			return fmt.Errorf("bgp gtsm: %w", os.NewSyscallError("setsockopt IP_MINTTL", err))
		}
	}
	if p.MD5Key != "" {
		if err := setMD5(fd, peer, p.MD5Key); err != nil {
			return fmt.Errorf("bgp tcp md5: %w", err)
		}
	}
	return nil
}

// setMD5 has the kernel sign every segment to peer with key and drop the ones
// from it that are not signed with it.
func setMD5(fd int, peer netip.Addr, key Key) error {
	sig := unix.TCPMD5Sig{Keylen: uint16(len(key))}
	*(*unix.RawSockaddrInet4)(unsafe.Pointer(&sig.Addr)) = unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: peer.As4()}
	copy(sig.Key[:], key)
	return os.NewSyscallError("setsockopt TCP_MD5SIG", unix.SetsockoptTCPMD5Sig(fd, unix.IPPROTO_TCP, unix.TCP_MD5SIG, &sig))
}
