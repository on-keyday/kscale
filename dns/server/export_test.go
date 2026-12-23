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
