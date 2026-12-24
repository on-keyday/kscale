package container

import (
	"errors"
	"reflect"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

func TestEgressOwnerQuery(t *testing.T) {
	ok := pbaccess.ResourceContainerActionEgressOwnerArgsDTO{Source: "192.0.2.9:61234", At: "1970-01-01T09:02:00+09:00", Within: "30s", Remote: "203.0.113.7:443"}
	got, err := egressOwnerQuery(&ok)
	want := &pb.WorkloadServiceFindEgressSessionsRequest{Addr: "192.0.2.9", Port: 61234, FromUnixMs: 90000, ToUnixMs: 150000, RemoteAddr: "203.0.113.7", RemotePort: 443}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, %v; want %+v", got, err, want)
	}
	req := ok
	req.Remote, req.Within = "203.0.113.7", ""
	if got, err := egressOwnerQuery(&req); err != nil || got.RemotePort != 0 || got.RemoteAddr != "203.0.113.7" || got.ToUnixMs != 180000 {
		t.Errorf("%+v, %v", got, err)
	}
	for _, bad := range []func(*pbaccess.ResourceContainerActionEgressOwnerArgsDTO){
		func(r *pbaccess.ResourceContainerActionEgressOwnerArgsDTO) { r.Source = "192.0.2.9" },
		func(r *pbaccess.ResourceContainerActionEgressOwnerArgsDTO) { r.Source = "192.0.2.9:0" },
		func(r *pbaccess.ResourceContainerActionEgressOwnerArgsDTO) { r.At = "" },
		func(r *pbaccess.ResourceContainerActionEgressOwnerArgsDTO) { r.At = "2026-01-02T15:04:05" },
		func(r *pbaccess.ResourceContainerActionEgressOwnerArgsDTO) { r.Within = "-1m" },
		func(r *pbaccess.ResourceContainerActionEgressOwnerArgsDTO) { r.Remote = "example.com" },
	} {
		req := ok
		bad(&req)
		if got, err := egressOwnerQuery(&req); err == nil {
			t.Errorf("%+v is taken: %+v", req, got)
		}
	}
}

func TestEgressOwnerLines(t *testing.T) {
	q := &pb.WorkloadServiceFindEgressSessionsRequest{Addr: "192.0.2.9", Port: 61234}
	other := egressAnswer{node: "n0", resp: &pb.WorkloadServiceFindEgressSessionsResponse{Unknown: []string{"the record begins later"}}}
	known := func(unknown []string, s ...*pb.WorkloadServiceEgressSession) egressAnswer {
		return egressAnswer{node: "n1", resp: &pb.WorkloadServiceFindEgressSessionsResponse{KnownAddr: true, Sessions: s, Unknown: unknown}}
	}
	for _, c := range []struct {
		name    string
		answers []egressAnswer
		want    []string
	}{
		{"found", []egressAnswer{other, known([]string{"why"},
			&pb.WorkloadServiceEgressSession{Container: "web", SandboxId: "abc", PodIp: "10.200.0.2", PodPort: 40001, Proto: 6, RemoteAddr: "203.0.113.7", RemotePort: 443, FirstUnixMs: 1000, LastUnixMs: 61000},
			&pb.WorkloadServiceEgressSession{PodIp: "10.200.0.3", PodPort: 5000, Proto: 17, RemoteAddr: "198.51.100.53", RemotePort: 53, LastUnixMs: 1000, Open: true, Moved: true})},
			[]string{
				"n1 web: tcp 192.0.2.9:61234 to 203.0.113.7:443 pod=10.200.0.2:40001 sandbox=abc first=1970-01-01T00:00:01Z last=1970-01-01T00:01:01Z",
				"n1 ?: udp 192.0.2.9:61234 to 198.51.100.53:53 pod=10.200.0.3:5000 sandbox=? first=? last=1970-01-01T00:00:01Z open (began at an unknown time, maybe after the one asked for) moved (on another port at first)",
				"n1: UNKNOWN why"}},
		{"nobody", []egressAnswer{other, known(nil)}, []string{"no container sent from 192.0.2.9:61234 in that time"}},
		{"not known", []egressAnswer{known([]string{"why"})}, []string{
			"no recorded session of a container on 192.0.2.9:61234 in that time, but the record is not complete", "n1: UNKNOWN why"}},
		{"nobody, but a node did not answer", []egressAnswer{known(nil), {node: "n2", err: errors.New("no record")}}, []string{
			"no recorded session of a container on 192.0.2.9:61234 in that time, but the record is not complete", "n2: ERROR no record"}},
		{"no such node", []egressAnswer{other, {node: "n2", err: errors.New("no record")}}, []string{
			"no node that answered is known to have sent from 192.0.2.9", "n2: ERROR no record"}},
	} {
		if got := egressOwnerLines(q, c.answers); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n%q\nwant\n%q", c.name, got, c.want)
		}
	}
}
