package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/workload"
)

// remoteDatapath is the part of netdp.Datapath remoteSync drives.
type remoteDatapath interface {
	SetRemoteEndpoints([]workload.RemoteEndpoint) error
}

// remoteSync hands the control plane's remote endpoints (the containers of
// other nodes that peer_ports connect with this node's) to the datapath. One
// for the agent, shared by its connections: the set is the last one received,
// kept while the control plane is out of reach, and empty until the first
// arrives.
type remoteSync struct {
	dp     remoteDatapath
	logger *slog.Logger

	mu sync.Mutex
	// conn is the connection of the last set applied (workloadService.conn).
	conn uint64
}

// set applies the set a connection pushed. A push from an earlier connection
// than the last applied one is refused: its handler waited while the control
// plane, on a newer connection, sent a newer set. Within one connection the
// control plane sends one set at a time.
func (r *remoteSync) set(conn uint64, eps []*pb.WorkloadServiceRemoteEndpoint) error {
	rs, err := remoteEndpointsFromProto(eps)
	if err != nil {
		return err // nothing applied: the datapath keeps the last set
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if conn < r.conn {
		return fmt.Errorf("remote endpoints from connection %d not applied: connection %d has pushed since", conn, r.conn)
	}
	r.conn = conn
	// What the datapath reports is about single endpoints it left out (a name
	// or pod IP it cannot tell apart, a contested port); the rest is in place.
	// Not the push's error: the control plane would send the same set again.
	if err := r.dp.SetRemoteEndpoints(rs); err != nil {
		r.logger.Warn("netdp: remote endpoints", "error", err)
	}
	r.logger.Info("netdp: remote endpoints set", "count", len(rs))
	return nil
}

// remoteEndpointsFromProto parses a pushed set. Any entry that does not parse
// refuses the whole set: the control plane built it, and a set applied in part
// would look applied.
func remoteEndpointsFromProto(eps []*pb.WorkloadServiceRemoteEndpoint) ([]workload.RemoteEndpoint, error) {
	out := make([]workload.RemoteEndpoint, 0, len(eps))
	for _, e := range eps {
		if e.Name == "" {
			return nil, errors.New("remote endpoint: no name")
		}
		node, err := netip.ParseAddr(e.NodeAddr)
		if err != nil || !node.Is4() {
			return nil, fmt.Errorf("remote endpoint %s: node address %q: want an IPv4 address", e.Name, e.NodeAddr)
		}
		ip, err := netip.ParseAddr(e.PodIp)
		if err != nil || !ip.Is4() {
			return nil, fmt.Errorf("remote endpoint %s: pod IP %q: want an IPv4 address", e.Name, e.PodIp)
		}
		ports, err := workload.PeerPortsWithGroups(e.Name, e.PeerPorts, e.PeerGroupPorts, e.PeerGroupMembers)
		if err != nil {
			return nil, fmt.Errorf("remote endpoint %s: %w", e.Name, err)
		}
		out = append(out, workload.RemoteEndpoint{Name: e.Name, Node: node, PodIP: ip, PeerPorts: ports})
	}
	return out, nil
}

func (s *workloadService) SetRemoteEndpoints(ctx context.Context, req *pb.WorkloadServiceSetRemoteEndpointsRequest) (*wkt.Empty, error) {
	if err := s.remote.set(s.conn, req.Endpoints); err != nil {
		return nil, err
	}
	return &wkt.Empty{}, nil
}

// ListPodEndpoints reports the pods the datapath was last synced with
// (endpointSync.run). Before the first sync the answer is an error: an empty
// list would say that no pod runs here.
func (s *workloadService) ListPodEndpoints(ctx context.Context, _ *wkt.Empty) (*pb.WorkloadServiceListPodEndpointsResponse, error) {
	eps, ok := s.sync.synced()
	if !ok {
		return nil, errors.New("pod endpoints not synced yet (no ApplyContainers since the agent started)")
	}
	resp := &pb.WorkloadServiceListPodEndpointsResponse{RemotePeerGroups: true}
	for _, e := range eps {
		resp.Endpoints = append(resp.Endpoints, &pb.WorkloadServicePodEndpoint{Name: e.Name, PodIp: e.PodIP.String()})
	}
	return resp, nil
}
