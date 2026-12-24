package main

import (
	"context"
	"net/netip"
	"reflect"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/workload/egresslog"
)

func TestFindEgressSessions(t *testing.T) {
	var asked egresslog.Query
	s := &workloadService{egressSessions: func(_ context.Context, q egresslog.Query) (egresslog.Result, error) {
		asked = q
		return egresslog.Result{KnownAddr: true, Unknown: []string{"why"}, Sessions: []egresslog.Session{{
			Owner: egresslog.Owner{Container: "web", Sandbox: "abc", PodIP: netip.MustParseAddr("10.200.0.2")},
			Proto: 6, PodPort: 40001, Remote: netip.MustParseAddrPort("203.0.113.7:443"), Last: time.UnixMilli(2000), Open: true,
		}}}, nil
	}}
	got, err := s.FindEgressSessions(context.Background(), &pb.WorkloadServiceFindEgressSessionsRequest{
		Addr: "192.0.2.9", Port: 61234, FromUnixMs: 1, ToUnixMs: 2, RemoteAddr: "203.0.113.7"})
	if err != nil {
		t.Fatal(err)
	}
	if want := (egresslog.Query{Addr: netip.MustParseAddrPort("192.0.2.9:61234"), From: time.UnixMilli(1), To: time.UnixMilli(2),
		Remote: netip.MustParseAddrPort("203.0.113.7:0")}); asked != want {
		t.Errorf("asked %+v, want %+v", asked, want)
	}
	want := &pb.WorkloadServiceFindEgressSessionsResponse{KnownAddr: true, Unknown: []string{"why"}, Sessions: []*pb.WorkloadServiceEgressSession{{
		Container: "web", SandboxId: "abc", PodIp: "10.200.0.2", PodPort: 40001, Proto: 6, RemoteAddr: "203.0.113.7", RemotePort: 443, LastUnixMs: 2000, Open: true}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if _, err := s.FindEgressSessions(context.Background(), &pb.WorkloadServiceFindEgressSessionsRequest{Addr: "192.0.2.9"}); err == nil {
		t.Error("port 0 is taken")
	}
}
