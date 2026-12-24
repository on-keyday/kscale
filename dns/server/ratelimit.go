package server

import (
	"hash/maphash"
	"net/netip"
	"sync/atomic"
	"time"
)

// udpRate is how many UDP queries a second one network (IPv4 /24, IPv6 /64) is answered
// in full. Beyond it no response is larger than its query: whoever puts the address of
// somebody else on queries has no more of them amplified, and a resolver with that many
// real ones is told to ask over TCP. The number and the networks are those NSD suggests.
const udpRate = 200

// rateLimiter counts queries by network and second. Networks that share a slot share its
// count, so a flood from ever new addresses costs no memory.
type rateLimiter struct {
	perSecond uint32
	seed      maphash.Seed // else one could choose addresses that share a slot with somebody
	slots     [4096]atomic.Uint64
}

func newRateLimiter(perSecond uint32) *rateLimiter {
	return &rateLimiter{perSecond: perSecond, seed: maphash.MakeSeed()}
}

// over counts one query from addr at now, and reports whether its network had more than
// its share in this second.
func (r *rateLimiter) over(addr netip.Addr, now time.Time) bool {
	addr = addr.Unmap().WithZone("")
	bits := 64
	if addr.Is4() {
		bits = 24
	}
	network, _ := addr.Prefix(bits)
	slot := &r.slots[maphash.Comparable(r.seed, network)%uint64(len(r.slots))]
	second := uint64(uint32(now.Unix())) << 32 // the lower half is the count
	for {
		old := slot.Load()
		next := second + 1
		if old&^(1<<32-1) == second {
			if uint32(old) >= r.perSecond {
				return true
			}
			next = old + 1
		}
		if slot.CompareAndSwap(old, next) {
			return false
		}
	}
}
