package server

import (
	"log/slog"
	"time"

	"github.com/cloudflare/cloudflare-go"
)

// NewCloudflareDNSWithTimes is NewCloudflareDNS with another first retry delay and
// resync interval.
func NewCloudflareDNSWithTimes(retryMin, resync time.Duration, logger *slog.Logger, opts ...cloudflare.Option) Server {
	c := newCloudflareDNS(logger, opts...)
	c.retryMin, c.resync = retryMin, resync
	return c
}

const (
	MaxTCPConns        = maxTCPConns
	MaxTCPConnsPerHost = maxTCPConnsPerHost
)

// NewServerWithIdle is NewServer with another idle timeout for TCP.
func NewServerWithIdle(idle time.Duration, logger *slog.Logger) Server {
	s := NewServer(logger).(*server)
	s.tcpIdle = idle
	return s
}

const UDPRate = udpRate

// SetUDPRate sets another udpRate, for before the start.
func SetUDPRate(s Server, perSecond uint32) { s.(*server).udpRate = perSecond }

func Respond(s Server, query []byte, tcp bool) []byte {
	if tcp {
		return s.(*server).respond(query, viaTCP)
	}
	return s.(*server).respond(query, viaUDP)
}

func RespondOverRate(s Server, query []byte) []byte { return s.(*server).respond(query, viaUDPOver) }
