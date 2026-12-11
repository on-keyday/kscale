package certificate

import (
	"context"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

func TestCaInfo(t *testing.T) {
	notAfter := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	info := ca.CAInfo{CommonName: "kscale Root CA", SerialNumber: "1", NotBefore: notAfter.Add(-10 * 365 * 24 * time.Hour), NotAfter: notAfter}
	for _, tc := range []struct {
		now     time.Time
		days    uint64
		expired bool
	}{
		{notAfter.Add(-(30*24 + 5) * time.Hour), 30, false},
		{notAfter.Add(time.Second), 0, true},
	} {
		h := &Handlers{CAInfo: func() ca.CAInfo { return info }, Now: func() time.Time { return tc.now }}
		resp, err := h.CaInfo(context.Background(), &pbaccess.ResourceCertificateActionCaInfoArgsDTO{})
		if err != nil {
			t.Fatal(err)
		}
		if !resp.NotAfter.Equal(notAfter) || !resp.NotBefore.Equal(info.NotBefore) || resp.CommonName != info.CommonName || resp.SerialNumber != "1" {
			t.Fatalf("CaInfo = %+v, want the CA's fields", resp)
		}
		if resp.RemainingDays != tc.days || resp.Expired != tc.expired {
			t.Fatalf("at %v: remaining_days=%d expired=%v, want %d %v", tc.now, resp.RemainingDays, resp.Expired, tc.days, tc.expired)
		}
	}
}
