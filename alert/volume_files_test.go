package alert

import (
	"strings"
	"testing"
	"time"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

func TestVolumeFilesLeft(t *testing.T) {
	e := resourceEnv(t, "n")
	k := key(KindVolumeFilesLeft, "n")
	set := func(v *pbstat.DeletedVolumesStat) {
		e.Stat.Set("n", &pbstat.StatBatch{Stats: []*pbstat.Stats{{CommonName: "n"}, {DeletedVolumes: v}}})
	}
	for _, v := range []*pbstat.DeletedVolumesStat{nil, {}} {
		set(v)
		if got := e.evaluate(time.Now()); len(got) != 0 {
			t.Errorf("%+v: %+v", v, got)
		}
	}
	set(&pbstat.DeletedVolumesStat{LeftoverCount: 2, LeftoverBytes: 3 << 30, LeftoverExample: "/v/.deleted-a.X"})
	if _, ok := e.evaluate(time.Now().Add(time.Hour))[k]; ok {
		t.Error("started by old stats")
	}
	e.tick(time.Now())
	a, ok := e.active[k]
	if !ok || a.Severity != SevWarning || !strings.Contains(a.Message, "2 deleted volume(s)") || !strings.Contains(a.Message, "3.0 GiB") || !strings.Contains(a.Message, "/v/.deleted-a.X") {
		t.Errorf("got %+v", a)
	}
	if _, ok := e.evaluate(time.Now().Add(time.Hour))[k]; !ok {
		t.Error("ended by old stats")
	}
	set(nil)
	if _, ok := e.evaluate(time.Now())[k]; ok {
		t.Error("still there after the files are gone")
	}
}
