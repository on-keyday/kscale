package edge

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

// A request the ABI's fixed widths cannot carry whole (255 query pairs: len u8;
// 65535-byte strings: len u16) is cut to fit rather than refused — a refusal
// means the module never sees the request at all.
func TestGetRequestInfoCutsToFit(t *testing.T) {
	var q []string
	for i := 0; i < 300; i++ {
		q = append(q, fmt.Sprintf("k%d=v", i))
	}
	r := httptest.NewRequest("GET", "/x?"+strings.Join(q, "&"), nil)
	r.Header.Set("Cookie", strings.Repeat("c", 70000))
	r.Header.Set("X-"+strings.Repeat("k", 70000), "v")
	info, err := getRequestInfo(1, 1, r)
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if n := len(info.Path.Query); n != 255 {
		t.Errorf("%d query pairs, want 255", n)
	}
	for _, f := range info.Header.Fields {
		if len(f.Key.Data) > 65535 || len(f.Value.Data) > 65535 {
			t.Errorf("field %d/%d bytes", len(f.Key.Data), len(f.Value.Data))
		}
		if strings.EqualFold(string(f.Key.Data), "cookie") && len(f.Value.Data) != 65535 {
			t.Errorf("cookie cut to %d, want 65535", len(f.Value.Data))
		}
	}
}
