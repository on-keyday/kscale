package speaker

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
)

// Protection is what guards the TCP session against packets that are not the
// peer's. The kernel does the checks, from the first segment on, and drops
// what fails them without a word, so both ends must be set up alike: a peer that is
// not seems to fall silent, during the dial or right after it. A protection the
// kernel refuses to set fails the dial; the session never runs without it.
type Protection struct {
	// GTSMHops turns on the Generalized TTL Security Mechanism (RFC 5082) for a
	// peer at most this many hops away (1: on the same link): packets are sent
	// with TTL 255, and received ones with a TTL under 256 - GTSMHops are
	// dropped. 0: off.
	GTSMHops uint8
	// MD5Key turns on the TCP MD5 signature option (RFC 2385) with this key
	// (CheckMD5Key). "": off.
	MD5Key Key
}

// Key is a shared secret. fmt prints it as [redacted], also inside a struct, and slog
// as an attribute of its own. encoding/json writes it out, for the agent's checkpoint,
// and with it slog.JSONHandler when a struct that holds a key is logged: do not.
type Key string

const redacted = "[redacted]"

func (k Key) String() string {
	if k == "" {
		return ""
	}
	return redacted
}

func (k Key) GoString() string { return fmt.Sprintf("%q", k.String()) }

func (k Key) LogValue() slog.Value { return slog.StringValue(k.String()) }

// TCPAuthMD5 is the declared tcp_auth that asks for the TCP MD5 signature option.
const TCPAuthMD5 = "md5"

// maxMD5Key is the kernel's limit (TCP_MD5SIG_MAXKEYLEN).
const maxMD5Key = 80

// CheckMD5Key refuses a key the kernel does not take, and one with a character
// outside printable ASCII or a space: a router's configuration cannot hold it as
// is, and a newline from a file would show only as a router that does not
// answer. The error does not quote the key.
func CheckMD5Key(k Key) error {
	if len(k) == 0 || len(k) > maxMD5Key {
		return fmt.Errorf("bgp TCP MD5 key of %d octets: must be 1..%d", len(k), maxMD5Key)
	}
	for i := range len(k) {
		if k[i] <= ' ' || k[i] > '~' {
			return fmt.Errorf("bgp TCP MD5 key: octet %d is a space, a control character or not ASCII", i+1)
		}
	}
	return nil
}

// ParseProtection reads the declared protection: gtsmHops 0 (off) or 1..254,
// tcpAuth "" (off) or "md5", which needs a key. A key without tcpAuth is refused:
// it would protect nothing.
func ParseProtection(gtsmHops uint32, tcpAuth string, key Key) (Protection, error) {
	if gtsmHops > 254 {
		return Protection{}, fmt.Errorf("bgp gtsm hops %d: must be 0 (off) or 1..254", gtsmHops)
	}
	p := Protection{GTSMHops: uint8(gtsmHops)}
	switch tcpAuth {
	case "":
		if key != "" {
			return Protection{}, fmt.Errorf("bgp tcp auth key without tcp auth: set it to %q", TCPAuthMD5)
		}
	case TCPAuthMD5:
		if err := CheckMD5Key(key); err != nil {
			return Protection{}, err
		}
		p.MD5Key = key
	default:
		return Protection{}, fmt.Errorf("bgp tcp auth %q: must be empty (off) or %q", tcpAuth, TCPAuthMD5)
	}
	return p, nil
}

// Check refuses a protection the kernel cannot be given.
func (p Protection) Check() error {
	if p.GTSMHops == 255 {
		return errors.New("bgp: gtsm hops 255: at most 254")
	}
	if p.MD5Key != "" {
		return CheckMD5Key(p.MD5Key)
	}
	return nil
}

// minTTL is the lowest TTL accepted from the peer under GTSM.
func (p Protection) minTTL() int { return 256 - int(p.GTSMHops) }

// String names the protections that are on, without the key ("" when none is).
func (p Protection) String() string {
	var on []string
	if p.GTSMHops != 0 {
		on = append(on, fmt.Sprintf("GTSM (TTL >= %d)", p.minTTL()))
	}
	if p.MD5Key != "" {
		on = append(on, "TCP MD5")
	}
	return strings.Join(on, ", ")
}

// explain adds to a dial that timed out what the protection may have to do with
// it: the kernel tells of a mismatch in no other way.
func (p Protection) explain(err error) error {
	var ne net.Error
	if p == (Protection{}) || !errors.As(err, &ne) || !ne.Timeout() {
		return err
	}
	var why []string
	if p.MD5Key != "" {
		why = append(why, "it has another TCP MD5 key or none")
	}
	if p.GTSMHops != 0 {
		why = append(why, fmt.Sprintf("its packets arrive with a TTL under %d", p.minTTL()))
	}
	return fmt.Errorf("%w: the peer is down or unreachable, or %s", err, strings.Join(why, ", or "))
}

// explainNoOpen is explain for a session that ended because no OPEN came in time.
func (p Protection) explainNoOpen(err error) error {
	var ne *NotificationError
	if p.GTSMHops == 0 || !errors.As(err, &ne) || ne.FromPeer || ne.Code != 4 {
		return err
	}
	return fmt.Errorf("no OPEN from the peer, whose packets may arrive with a TTL under %d: %w", p.minTTL(), err)
}
