package dataplane

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
)

func TestReconnectBackoff(t *testing.T) {
	refusal := func(code pbca.HandshakeRejectCode, unverified error) error {
		return fmt.Errorf("mTLS handshake: %w", &ca.HandshakeRejectedError{Code: code, Unverified: unverified})
	}
	revoked := refusal(pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT, nil)
	usage := refusal(pbca.HandshakeRejectCode_REJECT_USAGE_MISMATCH, nil)

	var b reconnectBackoff
	for i, want := range []time.Duration{5, 10, 20, 40, 80, 120, 120} {
		err := revoked
		if i%2 == 1 {
			err = usage // both classes count
		}
		if got := b.next(err); got != want*time.Second {
			t.Fatalf("refusal %d: wait %v, want %v", i, got, want*time.Second)
		}
	}
	for name, err := range map[string]error{
		"timeout":      context.DeadlineExceeded,
		"no error":     nil,
		"migration":    refusal(pbca.HandshakeRejectCode_REJECT_ON_MIGRATION, nil),
		"internal":     refusal(pbca.HandshakeRejectCode_REJECT_INTERNAL, nil),
		"unknown code": refusal(9999, nil),
		"unverified":   refusal(pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT, errors.New("not signed")),
	} {
		b.next(revoked)
		b.next(revoked)
		for range 3 {
			if got := b.next(err); got != reconnectDelay {
				t.Errorf("%s: wait %v, want %v", name, got, reconnectDelay)
			}
		}
		if got := b.next(revoked); got != reconnectDelay {
			t.Errorf("first refusal after %s: wait %v, want %v", name, got, reconnectDelay)
		}
	}
}
