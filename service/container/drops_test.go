package container

import (
	"errors"
	"reflect"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
)

func TestDropLines(t *testing.T) {
	resp := &pb.WorkloadServiceListDropsResponse{Unrecorded: 7, Drops: []*pb.WorkloadServiceDrop{
		{Container: "web", Reason: "out_denied", Src: "10.200.0.2", Dst: "203.0.113.7", Proto: 6, SrcPort: 40001, DstPort: 443,
			TcpFlags: 0x02, Packets: 3, FirstUnixMs: 1000, LastUnixMs: 61000},
		{Container: "db", Reason: "reason_99", Src: "2001:db8::1", Dst: "2001:db8::2", Proto: 17, SrcPort: 53, DstPort: 5353, Packets: 1},
		{Container: "web", Reason: "out_denied", Src: "10.200.0.2", Dst: "198.51.100.1", Proto: 1, Packets: 2},
		{Reason: "out_denied", Packets: 1},
	}}
	const more = "n1: 7 dropped packets are not listed (more different ones at once than the node keeps)"
	web := []string{
		"n1 web: out_denied tcp 10.200.0.2:40001 to 203.0.113.7:443 packets=3 first=1970-01-01T00:00:01Z last=1970-01-01T00:01:01Z flags=SYN",
		"n1 web: out_denied icmp 10.200.0.2 to 198.51.100.1 packets=2 first=1970-01-01T00:00:00Z last=1970-01-01T00:00:00Z",
	}
	all := []string{
		web[0],
		"n1 db: reason_99 udp [2001:db8::1]:53 to [2001:db8::2]:5353 packets=1 first=1970-01-01T00:00:00Z last=1970-01-01T00:00:00Z",
		web[1],
		"n1 ?: out_denied not IP packets=1 first=1970-01-01T00:00:00Z last=1970-01-01T00:00:00Z",
		more,
	}
	if got := dropLines("n1", "", resp, nil); !reflect.DeepEqual(got, all) {
		t.Errorf("all:\n%q\nwant\n%q", got, all)
	}
	if got := dropLines("n1", "web", resp, nil); !reflect.DeepEqual(got, append(web, more)) {
		t.Errorf("web:\n%q", got)
	}
	if got := dropLines("n1", "web", nil, errors.New("no object")); !reflect.DeepEqual(got, []string{"n1: ERROR no object"}) {
		t.Errorf("error: %q", got)
	}
}
