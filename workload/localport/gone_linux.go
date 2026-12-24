package localport

import (
	"net"

	"golang.org/x/sys/unix"
)

// tcpClose is TCP_CLOSE of the kernel's enum tcp state.
const tcpClose = 7

// gone reports whether nothing of the connection of c is left: its other end reset it, or
// stopped answering the keepalive probes that net turns on. An end that closed its socket
// is gone a while later (about a minute, tcp_fin_timeout), when a probe finds nothing
// there: a FIN alone does not tell it from one that still reads.
func gone(c net.Conn) bool {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return false
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return true
	}
	var info *unix.TCPInfo
	var ierr error
	if err := raw.Control(func(fd uintptr) { info, ierr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) }); err != nil {
		return true // closed here
	}
	return ierr == nil && info.State == tcpClose
}
