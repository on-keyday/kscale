package dataplane

import (
	"log/slog"
	"testing"
	"time"

	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/stat"
)

func TestGetClock(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	s := &dpService{logger: slog.New(slog.DiscardHandler), now: func() time.Time { return at }}
	resp, err := s.GetClock(t.Context(), &wkt.Empty{})
	if err != nil || resp.UnixNano != at.UnixNano() {
		t.Fatalf("%+v, %v", resp, err)
	}
	if _, err := stat.ReadKernelClock(); err != nil {
		t.Logf("not checked: %v", err)
	} else if k := resp.Kernel; k == nil {
		t.Error("the kernel's view is missing")
	} else if k.MaxErrorUs < 0 || k.MaxErrorUs > 16_000_000 {
		t.Errorf("kernel: %+v", k)
	}
	s.now = nil
	before := time.Now().UnixNano()
	if resp, err = s.GetClock(t.Context(), &wkt.Empty{}); err != nil || resp.UnixNano < before || resp.UnixNano > time.Now().UnixNano() {
		t.Errorf("not the host's clock: %+v, %v", resp, err)
	}
}
