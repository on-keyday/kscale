package dataplanenode

import (
	"context"
	"encoding/json"
	"log/slog"
	"reflect"
	"testing"

	"github.com/on-keyday/kscale/dpbroker"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// TestSnapshotFoldsInExpectedNodes: declared nodes with no live connection appear
// as NotConnected rows (sorted), so absence is visible instead of silent — the
// expected_node advisory inventory's whole point.
func TestSnapshotFoldsInExpectedNodes(t *testing.T) {
	h := &Handlers{
		Broker: dpbroker.New(), // no connections
		Logger: slog.Default(),
		ExpectedNodes: func() map[string]string {
			return map[string]string{
				"s2.popcache.dp.system.kscale.local": "popcache",
				"s1.popcache.dp.system.kscale.local": "popcache",
			}
		},
	}
	resp, err := h.List(context.Background(), &pbaccess.ResourceDataplaneNodeActionListArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) != 2 {
		t.Fatalf("items = %+v, want the 2 declared-but-unconnected nodes", resp.Items)
	}
	for _, it := range resp.Items {
		if it.AppStatus != AppStatusNotConnected || it.ConnectionId != "" {
			t.Fatalf("declared-unconnected row = %+v", it)
		}
	}
	if resp.Items[0].CommonName != "s1.popcache.dp.system.kscale.local" {
		t.Fatalf("missing rows not sorted: %+v", resp.Items)
	}
	// Get resolves a declared-but-unconnected node too.
	got, err := h.Get(context.Background(), &pbaccess.ResourceDataplaneNodeActionGetArgsDTO{
		CommonName: "s2.popcache.dp.system.kscale.local",
	})
	if err != nil || got.AppStatus != AppStatusNotConnected {
		t.Fatalf("Get = %+v, %v", got, err)
	}
}

// Watch sends the same fields as get: watchRow copies them by hand.
func TestWatchRowHasEveryField(t *testing.T) {
	row := &pbaccess.ResourceDataplaneNodeActionGetResponseDTO{}
	v := reflect.ValueOf(row).Elem()
	for i := range v.NumField() {
		switch f := v.Field(i); f.Kind() {
		case reflect.String:
			f.SetString("x")
		case reflect.Bool:
			f.SetBool(true)
		case reflect.Uint32, reflect.Uint64:
			f.SetUint(uint64(i) + 1)
		case reflect.Slice:
			f.Set(reflect.ValueOf([]string{"x"}))
		default:
			t.Fatalf("%s: a kind this test does not set", v.Type().Field(i).Name)
		}
	}
	got, err := json.Marshal(watchRow(row))
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(row)
	if err != nil || string(got) != string(want) {
		t.Fatalf("watch %s, get %s (%v)", got, want, err)
	}
}
