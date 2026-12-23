package container

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
)

// dropsTimeout bounds the time Drops waits for the nodes.
const dropsTimeout = 10 * time.Second

// Drops reports what the pod-network datapath of the connected workload nodes
// dropped in about the last hour (WorkloadService.ListDrops), one line for each
// kind of packet, each node's latest first:
//
//	<node> <container>: <reason> <proto> <src> to <dst> packets=N first=T last=T [flags=SYN]
//	<node>: N dropped packets are not listed (...)
//	<node>: ERROR <why the node could not say>
//
// The container is "?" when the node cannot tell which one it was. Read-only.
// req.Name must be declared ("" = all, "?" included), but the nodes asked are all
// that match req.Node ("" = all): the container may have been moved since.
func (s *Service) Drops(ctx context.Context, req *pbaccess.ResourceContainerActionDropsArgsDTO) (*pbaccess.ResourceContainerActionDropsResponseDTO, error) {
	if req.Name != "" && !slices.ContainsFunc(s.Handlers.Desired(), func(c *pbaccess.ResourceContainerActionGetResponseDTO) bool { return c.Name == req.Name }) {
		return nil, fmt.Errorf("container %q is not declared", req.Name)
	}
	nodes := s.Broker.List("workload")
	if req.Node != "" {
		nodes = slices.DeleteFunc(slices.Clone(nodes), func(p *peer.Peer) bool { return s.Broker.MatchSpecificity(req.Node, "workload", p) <= 0 })
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("no connected workload node matches %q", cmp.Or(req.Node, "*"))
	}
	slices.SortFunc(nodes, func(a, b *peer.Peer) int { return cmp.Compare(a.CommonName(), b.CommonName()) })
	ctx, cancel := context.WithTimeout(ctx, dropsTimeout)
	defer cancel()
	lines := make([][]string, len(nodes))
	var wg sync.WaitGroup
	for i, p := range nodes {
		wg.Add(1)
		safe.Go(s.Logger, "container-drops", func() {
			defer wg.Done()
			resp, err := (*pb.WorkloadServiceListDropsResponse)(nil), errors.New("not asked") // if the call panics
			defer func() { lines[i] = dropLines(p.CommonName(), req.Name, resp, err) }()
			resp, err = pb.NewWorkloadServiceClient(rpc.NewTrsfStreamSource(p.Streams(), s.Logger)).ListDrops(ctx, &wkt.Empty{})
		})
	}
	wg.Wait()
	return &pbaccess.ResourceContainerActionDropsResponseDTO{Entries: slices.Concat(lines...)}, nil
}

// dropLines is one node's lines of Drops, for the container only unless that is "".
func dropLines(node, only string, resp *pb.WorkloadServiceListDropsResponse, err error) []string {
	if err != nil {
		return []string{fmt.Sprintf("%s: ERROR %v", node, err)}
	}
	var lines []string
	for _, d := range resp.Drops {
		if only != "" && d.Container != only {
			continue
		}
		line := fmt.Sprintf("%s %s: %s %s", node, cmp.Or(d.Container, "?"), d.Reason, dropFlow(d))
		line += fmt.Sprintf(" packets=%d first=%s last=%s", d.Packets, dropTime(d.FirstUnixMs), dropTime(d.LastUnixMs))
		if f := tcpFlags(d.TcpFlags); f != "" {
			line += " flags=" + f
		}
		lines = append(lines, line)
	}
	if resp.Unrecorded > 0 {
		lines = append(lines, fmt.Sprintf("%s: %d dropped packets are not listed (more different ones at once than the node keeps)", node, resp.Unrecorded))
	}
	return lines
}

func dropTime(unixMs int64) string { return time.UnixMilli(unixMs).UTC().Format(time.RFC3339) }

// dropFlow is "tcp 10.200.0.2:40001 to 203.0.113.7:443", without the ports for a
// protocol that has none.
func dropFlow(d *pb.WorkloadServiceDrop) string {
	if d.Src == "" && d.Dst == "" {
		return "not IP"
	}
	src, dst := d.Src, d.Dst
	if d.Proto == 6 || d.Proto == 17 {
		src = net.JoinHostPort(src, strconv.FormatUint(uint64(d.SrcPort), 10))
		dst = net.JoinHostPort(dst, strconv.FormatUint(uint64(d.DstPort), 10))
	}
	return protoName(d.Proto) + " " + src + " to " + dst
}

func protoName(p uint32) string {
	switch p {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 58:
		return "icmpv6"
	}
	return fmt.Sprintf("proto-%d", p)
}

// tcpFlags names the flags that say what a segment is for: a SYN alone opens a
// connection.
func tcpFlags(f uint32) string {
	var names []string
	for i, n := range []string{"FIN", "SYN", "RST", "PSH", "ACK"} {
		if f&(1<<i) != 0 {
			names = append(names, n)
		}
	}
	return strings.Join(names, ",")
}
