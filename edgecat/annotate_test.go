package edgecat

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/on-keyday/kscale/popcache/reqlog"
)

func TestAnnotateBounds(t *testing.T) {
	d := dsns(t)
	ctx := context.Background()
	tag := uniq("ann")
	insertRecords(t, d, []reqlog.Record{{Kind: reqlog.KindConn, ID: tag, TS: time.Now().UTC(), Node: "s1", SrcIP: "198.51.100.13",
		Conn: &reqlog.ConnInfo{Transport: "tcp", FirstBytes: []byte("OPTIONS /" + tag + " RTSP/1.0\r\n")}}})
	s := storeFor(t, d.catalog)
	if _, err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Annotate(ctx, "no-such-"+tag, "", "x", "m"); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("annotate missing id: %v", err)
	}
	id := rawTargetID("plain", Head([]byte("OPTIONS /"+tag+" RTSP/1.0\r\n")))
	if err := s.Annotate(ctx, id, "ssh", "an RTSP camera probe", "model-x"); err != nil {
		t.Fatal(err)
	}
	x, _ := target(t, s, id)
	if x.Hypothesis != "an RTSP camera probe" || x.Protocol != "rtsp" || x.Status != "annotated" {
		t.Fatalf("after annotate: %+v", x)
	}
	pending, err := s.Pending(ctx, 100000)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pending {
		if p.ID == id {
			t.Fatal("annotated target still pending")
		}
	}
}

func TestTakeUnknownOnce(t *testing.T) {
	d := dsns(t)
	ctx := context.Background()
	tag := uniq("unk")
	now := time.Now().UTC()
	insertRecords(t, d, []reqlog.Record{
		{ID: tag + "-1", TS: now, Node: "s1", SrcIP: "198.51.100.14", Method: "GET", Path: "/" + tag + "-a"},
		{ID: tag + "-2", TS: now, Node: "s1", SrcIP: "198.51.100.14", Method: "GET", Path: "/" + tag + "-b"},
	})
	s := storeFor(t, d.catalog)
	if _, err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	mine := func(ts []Target) int {
		n := 0
		for _, x := range ts {
			if x.Path == "/"+tag+"-a" || x.Path == "/"+tag+"-b" {
				n++
			}
		}
		return n
	}
	first, _, err := s.TakeUnknown(ctx)
	if err != nil || mine(first) != 2 {
		t.Fatalf("first take: %d of mine, err %v", mine(first), err)
	}
	again, commit, err := s.TakeUnknown(ctx) // not committed before: still there
	if err != nil || mine(again) != 2 {
		t.Fatalf("uncommitted take: %d of mine, err %v", mine(again), err)
	}
	if err := commit(ctx); err != nil {
		t.Fatal(err)
	}
	last, _, err := s.TakeUnknown(ctx)
	if err != nil || mine(last) != 0 {
		t.Fatalf("after commit: %d of mine, err %v", mine(last), err)
	}
}
