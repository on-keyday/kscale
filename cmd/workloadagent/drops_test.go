package main

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/workload/netdp"
)

func TestListDrops(t *testing.T) {
	s := &workloadService{drops: func() ([]netdp.Drop, uint64, error) {
		return []netdp.Drop{
			{Endpoint: "web", Reason: "out_denied", Src: netip.MustParseAddr("10.200.0.2"), Dst: netip.MustParseAddr("203.0.113.7"), Proto: 6,
				SrcPort: 40001, DstPort: 443, TCPFlags: 2, Packets: 3, First: time.UnixMilli(1000), Last: time.UnixMilli(2000)},
			{Reason: "out_denied", Packets: 1, First: time.UnixMilli(1), Last: time.UnixMilli(1)}, // no IP header
		}, 5, nil
	}}
	got, err := s.ListDrops(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := &pb.WorkloadServiceListDropsResponse{Unrecorded: 5, Drops: []*pb.WorkloadServiceDrop{
		{Container: "web", Reason: "out_denied", Src: "10.200.0.2", Dst: "203.0.113.7", Proto: 6,
			SrcPort: 40001, DstPort: 443, TcpFlags: 2, Packets: 3, FirstUnixMs: 1000, LastUnixMs: 2000},
		{Reason: "out_denied", Packets: 1, FirstUnixMs: 1, LastUnixMs: 1},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}

	s.drops = func() ([]netdp.Drop, uint64, error) { return nil, 0, errors.New("no object") }
	if _, err := s.ListDrops(context.Background(), nil); err == nil {
		t.Error("the datapath's error is lost")
	}
}
