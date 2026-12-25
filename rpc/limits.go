package rpc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/on-keyday/kscale/rpc/wire"
)

// The size limits live in frame.bgn (wire.MAX_NAME_LEN / wire.MAX_BODY_LEN): the
// generated Read refuses a declared length above them right after reading the
// varint, before reading (allocating) any of the bytes it announces, and the
// generated Append refuses to build such a frame. This file adds what a schema
// cannot express: how long a receiver waits for the request, and errors that say
// which limit was hit (the generated error is a bare "Assertion failed").

const (
	// DefaultHeaderTimeout bounds reading the RPCStreamHeader (at most
	// 2*(10+MAX_NAME_LEN) bytes), counted from when HandleService starts.
	DefaultHeaderTimeout = 10 * time.Second
	// DefaultRequestTimeout bounds reading the header and the request body
	// together. It has to fit the largest legitimate upload (a cplane_file of up to
	// 64 MiB by default) over a slow admin link; a sender this slow holds only a
	// goroutine and the bytes it has sent so far.
	DefaultRequestTimeout = 5 * time.Minute
)

func (c *RPCManager) headerTimeout() time.Duration {
	if c.HeaderTimeout > 0 {
		return c.HeaderTimeout
	}
	return DefaultHeaderTimeout
}

func (c *RPCManager) requestTimeout() time.Duration {
	if c.RequestTimeout > 0 {
		return c.RequestTimeout
	}
	return DefaultRequestTimeout
}

// BodyTooLargeError reports a body the frame limit refuses, on either side. What
// refused it is this side, not the peer: a request it will not send, a response it
// will not read or build. A caller that decides whether to try again needs to tell it
// from an RPCError, which is an answer that did come from the peer.
type BodyTooLargeError struct {
	What  string // "request" or "response"
	Bytes uint64 // the length the limit refused
}

func (e *BodyTooLargeError) Error() string {
	return fmt.Sprintf("rpc %s body of %d bytes exceeds the limit of %d", e.What, e.Bytes, wire.MAX_BODY_LEN)
}

// errBodyTooLarge reports a body the frame limit refuses, on either side.
func errBodyTooLarge(what string, n uint64) error {
	return &BodyTooLargeError{What: what, Bytes: n}
}

func errNameTooLong(what string, n uint64) error {
	return fmt.Errorf("rpc %s name of %d bytes exceeds the limit of %d", what, n, wire.MAX_NAME_LEN)
}

// checkHeaderLimits names the field of a header whose declared length is over
// the limit, or returns nil.
func checkHeaderLimits(h *wire.RPCStreamHeader) error {
	if h.ServiceLen.Value > wire.MAX_NAME_LEN {
		return errNameTooLong("service", h.ServiceLen.Value)
	}
	if h.MethodLen.Value > wire.MAX_NAME_LEN {
		return errNameTooLong("method", h.MethodLen.Value)
	}
	return nil
}

// readFailure maps a failed read of the request to the status sent back:
// a declared length over the limit (limitErr non-nil) is resource_exhausted, a
// read cut off by readCtx's deadline (while the stream's own ctx is still live)
// is deadline_exceeded, anything else keeps fallback.
func readFailure(ctx, readCtx context.Context, limitErr, err error, fallback wire.RPCStatus) (wire.RPCStatus, error) {
	if limitErr != nil {
		return wire.RPCStatus_ResourceExhausted, limitErr
	}
	if ctx.Err() == nil && errors.Is(readCtx.Err(), context.DeadlineExceeded) {
		return wire.RPCStatus_DeadlineExceeded, fmt.Errorf("request not received in time: %w", err)
	}
	return fallback, err
}
