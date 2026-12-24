package container

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
)

// egressOwnerTimeout bounds the time EgressOwner waits for the nodes.
const egressOwnerTimeout = 20 * time.Second

// EgressOwner reports which containers sent from a node's address and port around
// a time (WorkloadService.FindEgressSessions), one line for each session:
//
//	<node> <container>: <proto> <addr> to <remote> pod=<ip:port> sandbox=<id> first=T last=T [open] [moved]
//	<node>: UNKNOWN <why a session may be missing>
//	<node>: ERROR <why the node could not say>
//
// and one line that says so when there is no session. The container is "?" when
// the node cannot tell which one it was, and may not have had the port since first when
// the line says moved. first=? is a session that matches any time before its end: the
// node does not know when it began. Read-only.
func (s *Service) EgressOwner(ctx context.Context, req *pbaccess.ResourceContainerActionEgressOwnerArgsDTO) (*pbaccess.ResourceContainerActionEgressOwnerResponseDTO, error) {
	q, err := egressOwnerQuery(req)
	if err != nil {
		return nil, err
	}
	nodes := s.Broker.List("workload")
	if req.Node != "" {
		nodes = slices.DeleteFunc(slices.Clone(nodes), func(p *peer.Peer) bool { return s.Broker.MatchSpecificity(req.Node, "workload", p) <= 0 })
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("no connected workload node matches %q", cmp.Or(req.Node, "*"))
	}
	slices.SortFunc(nodes, func(a, b *peer.Peer) int { return cmp.Compare(a.CommonName(), b.CommonName()) })
	ctx, cancel := context.WithTimeout(ctx, egressOwnerTimeout)
	defer cancel()
	answers := make([]egressAnswer, len(nodes))
	var wg sync.WaitGroup
	for i, p := range nodes {
		answers[i] = egressAnswer{node: p.CommonName(), err: errors.New("not asked")} // if the call panics
		wg.Add(1)
		safe.Go(s.Logger, "container-egress-owner", func() {
			defer wg.Done()
			resp, err := pb.NewWorkloadServiceClient(rpc.NewTrsfStreamSource(p.Streams(), s.Logger)).FindEgressSessions(ctx, q)
			answers[i].resp, answers[i].err = resp, err
		})
	}
	wg.Wait()
	return &pbaccess.ResourceContainerActionEgressOwnerResponseDTO{Entries: egressOwnerLines(q, answers)}, nil
}

// egressOwnerQuery is the question to the nodes.
func egressOwnerQuery(req *pbaccess.ResourceContainerActionEgressOwnerArgsDTO) (*pb.WorkloadServiceFindEgressSessionsRequest, error) {
	addr, err := netip.ParseAddrPort(req.Source)
	if err != nil || addr.Port() == 0 {
		return nil, fmt.Errorf("source %q: want the node's address and the port, as in 203.0.113.9:61234", req.Source)
	}
	at, err := time.Parse(time.RFC3339, req.At)
	if err != nil {
		return nil, fmt.Errorf("at %q: want a time with its zone, as in 2026-01-02T15:04:05Z", req.At)
	}
	within, err := time.ParseDuration(cmp.Or(req.Within, "1m"))
	if err != nil || within < 0 {
		return nil, fmt.Errorf("within %q: want a duration, as in 1m", req.Within)
	}
	q := &pb.WorkloadServiceFindEgressSessionsRequest{
		Addr: addr.Addr().Unmap().String(), Port: uint32(addr.Port()),
		FromUnixMs: at.Add(-within).UnixMilli(), ToUnixMs: at.Add(within).UnixMilli(),
	}
	if req.Remote != "" {
		remote, err := netip.ParseAddr(req.Remote)
		if err != nil {
			ap, err := netip.ParseAddrPort(req.Remote)
			if err != nil {
				return nil, fmt.Errorf("remote %q: want an address, or address:port", req.Remote)
			}
			remote, q.RemotePort = ap.Addr(), uint32(ap.Port())
		}
		q.RemoteAddr = remote.Unmap().String()
	}
	return q, nil
}

type egressAnswer struct {
	node string
	resp *pb.WorkloadServiceFindEgressSessionsResponse
	err  error
}

// egressOwnerLines is the answer of EgressOwner. A node that never sent from the
// address says nothing, also not what it does not know.
func egressOwnerLines(q *pb.WorkloadServiceFindEgressSessionsRequest, answers []egressAnswer) []string {
	addr := net.JoinHostPort(q.Addr, strconv.FormatUint(uint64(q.Port), 10))
	var found, unknown, failed []string
	known := false
	for _, a := range answers {
		if a.err != nil {
			failed = append(failed, fmt.Sprintf("%s: ERROR %v", a.node, a.err))
			continue
		}
		if !a.resp.KnownAddr {
			continue
		}
		known = true
		for _, e := range a.resp.Sessions {
			first := "?"
			if e.FirstUnixMs != 0 {
				first = dropTime(e.FirstUnixMs)
			}
			line := fmt.Sprintf("%s %s: %s %s to %s pod=%s sandbox=%s first=%s last=%s", a.node, cmp.Or(e.Container, "?"), protoName(e.Proto), addr,
				net.JoinHostPort(e.RemoteAddr, strconv.FormatUint(uint64(e.RemotePort), 10)),
				net.JoinHostPort(e.PodIp, strconv.FormatUint(uint64(e.PodPort), 10)), cmp.Or(e.SandboxId, "?"), first, dropTime(e.LastUnixMs))
			if e.Open {
				line += " open"
			}
			if e.FirstUnixMs == 0 {
				line += " (began at an unknown time, maybe after the one asked for)"
			}
			if e.Moved {
				line += " moved (on another port at first)"
			}
			found = append(found, line)
		}
		for _, u := range a.resp.Unknown {
			unknown = append(unknown, fmt.Sprintf("%s: UNKNOWN %s", a.node, u))
		}
	}
	if len(found) == 0 {
		switch {
		case !known:
			found = []string{fmt.Sprintf("no node that answered is known to have sent from %s", q.Addr)}
		case len(unknown) > 0 || len(failed) > 0: // another node may have had the address too
			found = []string{fmt.Sprintf("no recorded session of a container on %s in that time, but the record is not complete", addr)}
		default:
			found = []string{fmt.Sprintf("no container sent from %s in that time", addr)}
		}
	}
	return slices.Concat(found, unknown, failed)
}
