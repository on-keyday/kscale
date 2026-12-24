package stats

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/dpbroker"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

// get takes the node selectors the other calls take, and a name that matches no node is an
// error that lists the nodes: an empty answer would read as a node without load.
func TestGetSelectors(t *testing.T) {
	h := &Handlers{Cache: NewCache(), Broker: dpbroker.New(), Logger: slog.New(slog.DiscardHandler)}
	for _, cn := range []string{"n1.net.example", "n2.net.example"} {
		connectNode(t, h.Broker, cn, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "") })
		h.Cache.Set(cn, &pbstat.StatBatch{Stats: []*pbstat.Stats{{CommonName: cn}}})
	}
	for sel, want := range map[string]string{
		"":               "n1.net.example n2.net.example",
		"*":              "n1.net.example n2.net.example",
		"net/*":          "n1.net.example n2.net.example",
		"net/n1":         "n1.net.example",
		"n2":             "n2.net.example",
		"n2.net.example": "n2.net.example",
	} {
		b, err := h.Get(t.Context(), &pbaccess.ResourceStatsActionGetArgsDTO{CommonName: sel})
		if err != nil {
			t.Errorf("%q: %v", sel, err)
			continue
		}
		var got []string
		for _, s := range b.Stats {
			got = append(got, s.CommonName)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q: %v, want %s", sel, got, want)
		}
	}
	for _, sel := range []string{"n1.net", "popcache/n1", "n3"} {
		if b, err := h.Get(t.Context(), &pbaccess.ResourceStatsActionGetArgsDTO{CommonName: sel}); err == nil || !strings.Contains(err.Error(), "net/n1, net/n2") {
			t.Errorf("%q: %+v, %v", sel, b, err)
		}
	}
}
