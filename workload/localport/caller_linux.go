package localport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// inetDiagSockID, inetDiagReqV2 and inetDiagMsg are the kernel's structs of the
// same names (linux/inet_diag.h): ports and addresses in network byte order, the
// rest in the machine's.
type inetDiagSockID struct {
	SPort, DPort [2]byte
	Src, Dst     [16]byte
	If           uint32
	Cookie       [2]uint32
}

type inetDiagReqV2 struct {
	Family, Protocol, Ext, Pad uint8
	States                     uint32
	ID                         inetDiagSockID
}

type inetDiagMsg struct {
	Family, State, Timer, Retrans uint8
	ID                            inetDiagSockID
	Expires, RQueue, WQueue       uint32
	UID, Inode                    uint32
}

// Serialize and Len implement nl.NetlinkRequestData.
func (r *inetDiagReqV2) Serialize() []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.NativeEndian, r) // fixed size, into memory
	return b.Bytes()
}

func (r *inetDiagReqV2) Len() int { return binary.Size(r) }

// States of a TCP socket (net/tcp_states.h) that the tests below name.
const (
	tcpEstablished = 1
	tcpFinWait1    = 4
	tcpFinWait2    = 5
	tcpCloseWait   = 8
)

// loopbackIfindex is lo's in every network namespace (LOOPBACK_IFINDEX, net/flow.h):
// both ends of a connection to 127.0.0.1 are there.
const loopbackIfindex = 1

// callerUID is the uid that owns the other end of c, a connection accepted on the
// node's loopback: the user that made the socket, whoever holds it now. It asks
// the kernel (sock_diag(7)) for the one socket with c's addresses swapped.
//
// It never guesses. What the kernel says of a socket that is not, or no longer,
// c's other end looks like an answer: a closed one has uid 0, and without a
// connected socket the lookup finds one that listens on the port. All of
// that is an error here. A caller that sends and closes before it is looked up
// therefore has no uid.
//
// Not netlink.SocketGet: it asks for a dump, which the kernel filters by the ports
// alone, so another connection with the same ports between other addresses (all of
// 127/8 is the node's) could answer for this one.
func callerUID(c net.Conn) (uint32, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return 0, fmt.Errorf("not a TCP connection: %T", c)
	}
	caller, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return 0, err
	}
	self, err := netip.ParseAddrPort(c.LocalAddr().String())
	if err != nil {
		return 0, err
	}
	m, err := diagSocket(caller, self)
	if err != nil {
		return 0, fmt.Errorf("look up the caller's socket: %w", err)
	}
	if m.Inode == 0 {
		return 0, errors.New("the caller has closed its socket")
	}
	if m.State != tcpEstablished && m.State != tcpFinWait1 && m.State != tcpFinWait2 {
		return 0, fmt.Errorf("the caller's socket is in TCP state %d", m.State)
	}
	// Last: as long as this end lives no other connection has its addresses, so the
	// socket found was this one's other end. After a reset it could be a later one's.
	if err := connected(tc); err != nil {
		return 0, err
	}
	return m.UID, nil
}

// diagSocket is the kernel's record of the TCP socket local -> remote.
func diagSocket(local, remote netip.AddrPort) (inetDiagMsg, error) {
	var m inetDiagMsg
	if !local.Addr().Is4() || !remote.Addr().Is4() {
		return m, fmt.Errorf("not IPv4: %v -> %v", local, remote)
	}
	// The interface matters only for a socket bound to one, which is found by it alone.
	id := inetDiagSockID{If: loopbackIfindex, Cookie: [2]uint32{nl.TCPDIAG_NOCOOKIE, nl.TCPDIAG_NOCOOKIE}}
	binary.BigEndian.PutUint16(id.SPort[:], local.Port())
	binary.BigEndian.PutUint16(id.DPort[:], remote.Port())
	copy(id.Src[:], local.Addr().AsSlice())
	copy(id.Dst[:], remote.Addr().AsSlice())
	req := nl.NewNetlinkRequest(nl.SOCK_DIAG_BY_FAMILY, 0) // no NLM_F_DUMP: one socket
	req.AddData(&inetDiagReqV2{Family: unix.AF_INET, Protocol: unix.IPPROTO_TCP, States: ^uint32(0), ID: id})
	msgs, err := req.Execute(unix.NETLINK_INET_DIAG, nl.SOCK_DIAG_BY_FAMILY)
	if err != nil {
		return m, err
	}
	if len(msgs) != 1 {
		return m, fmt.Errorf("%d answers", len(msgs))
	}
	if err := binary.Read(bytes.NewReader(msgs[0]), binary.NativeEndian, &m); err != nil {
		return m, err
	}
	gotLocal, gotRemote := m.addrs()
	if gotLocal != local || gotRemote != remote {
		return m, fmt.Errorf("the kernel answered with the socket %v -> %v", gotLocal, gotRemote)
	}
	return m, nil
}

// addrs are the socket's own and its peer's address; an IPv6 socket that talks
// IPv4 has them mapped.
func (m *inetDiagMsg) addrs() (local, remote netip.AddrPort) {
	addr := func(b [16]byte) netip.Addr {
		if m.Family == unix.AF_INET {
			return netip.AddrFrom4([4]byte(b[:4]))
		}
		return netip.AddrFrom16(b).Unmap()
	}
	return netip.AddrPortFrom(addr(m.ID.Src), binary.BigEndian.Uint16(m.ID.SPort[:])),
		netip.AddrPortFrom(addr(m.ID.Dst), binary.BigEndian.Uint16(m.ID.DPort[:]))
}

// connected is nil while c can still pass data on: the caller may have finished
// writing, but nothing has reset the connection.
func connected(c *net.TCPConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var info *unix.TCPInfo
	var infoErr error
	if err := raw.Control(func(fd uintptr) {
		info, infoErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil {
		return err
	}
	if infoErr != nil {
		return fmt.Errorf("TCP_INFO: %w", infoErr)
	}
	if info.State != tcpEstablished && info.State != tcpCloseWait {
		return fmt.Errorf("the connection is over (TCP state %d)", info.State)
	}
	return nil
}
