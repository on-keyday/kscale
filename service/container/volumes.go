package container

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
	"github.com/on-keyday/kscale/workload"
)

// volumesTimeout bounds the time Volumes waits for the nodes.
const volumesTimeout = 10 * time.Second

// permitVolumeTimeout bounds the wait for the permit to delete a volume.
const permitVolumeTimeout = 10 * time.Second

// deleteVolumeTimeout, from when the agent's permit arrived, is longer than the agent
// takes: after it, the agent does not begin to delete, even if the request gets there only
// then (a test changes it).
var deleteVolumeTimeout = workload.VolumeDeleteLimit + 5*time.Second

// volumeOnNode is a volume of the node with that CommonName.
type volumeOnNode struct{ node, volume string }

// beginApply notes that req is being stored, until done is called. It is refused while a
// volume that req uses is being deleted on a node it is for: the container would start
// with an empty one.
func (s *Service) beginApply(req *pbaccess.ResourceContainerActionApplyArgsDTO) (done func(), err error) {
	s.volumeMu.Lock()
	defer s.volumeMu.Unlock()
	names := workload.VolumeNames(req.Volumes, req.EnvFiles)
	for d := range s.deleting {
		if slices.Contains(names, d.volume) && dpbroker.MatchSelector(req.Node, workloadDpType, d.node) > 0 {
			return nil, fmt.Errorf("volume %q is being deleted on %s, try again", d.volume, d.node)
		}
	}
	if s.applying == nil {
		s.applying = map[*pbaccess.ResourceContainerActionApplyArgsDTO]struct{}{}
	}
	s.applying[req] = struct{}{}
	return func() {
		s.volumeMu.Lock()
		defer s.volumeMu.Unlock()
		delete(s.applying, req)
	}, nil
}

// beginDelete notes that the volume v is being deleted, until done is called. It is
// refused while a container declared on the node uses v, or one that is being stored.
func (s *Service) beginDelete(v volumeOnNode) (done func(), err error) {
	s.volumeMu.Lock()
	defer s.volumeMu.Unlock()
	onNode := func(selector string) bool { return dpbroker.MatchSelector(selector, workloadDpType, v.node) > 0 }
	// Before the declarations are read: what is stored by then is among those.
	for req := range s.applying {
		if onNode(req.Node) && slices.Contains(workload.VolumeNames(req.Volumes, req.EnvFiles), v.volume) {
			return nil, fmt.Errorf("volume %q is used on %s by the container %s, which is being applied", v.volume, v.node, req.Name)
		}
	}
	if here, _ := volumeUsers(s.Handlers.Desired(), onNode, v.volume); len(here) > 0 {
		return nil, fmt.Errorf("volume %q is used on %s by the declared container(s) %s", v.volume, v.node, containerNames(here))
	}
	if _, ok := s.deleting[v]; ok {
		return nil, fmt.Errorf("volume %q is already being deleted on %s", v.volume, v.node)
	}
	if s.deleting == nil {
		s.deleting = map[volumeOnNode]struct{}{}
	}
	s.deleting[v] = struct{}{}
	return func() {
		s.volumeMu.Lock()
		defer s.volumeMu.Unlock()
		delete(s.deleting, v)
	}, nil
}

// Volumes lists the volumes of the connected workload nodes (WorkloadService.ListVolumes),
// one line each:
//
//	<node> <volume>: declared by <container>, ... [given to <container> at T] [created T] [uses N bytes]
//	<node> <volume>: not declared, but in use on the node by <what>, ...
//	<node> <volume>: orphaned [...] [(<container>, declared on <selector>, uses a volume of this name there; this data did not move)]
//	<node> <volume>: deleted, but files are left in <directory>: <why>
//	<node>: ERROR <why the node could not say>
//
// Read-only. req.Node and req.Volume narrow it down ("" = all).
func (s *Service) Volumes(ctx context.Context, req *pbaccess.ResourceContainerActionVolumesArgsDTO) (*pbaccess.ResourceContainerActionVolumesResponseDTO, error) {
	nodes := s.workloadNodes(req.Node)
	if len(nodes) == 0 {
		return nil, fmt.Errorf("no connected workload node matches %q", cmp.Or(req.Node, "*"))
	}
	ctx, cancel := context.WithTimeout(ctx, volumesTimeout)
	defer cancel()
	desired := s.Handlers.Desired()
	lines := make([][]string, len(nodes))
	var wg sync.WaitGroup
	for i, p := range nodes {
		wg.Add(1)
		safe.Go(s.Logger, "container-volumes", func() {
			defer wg.Done()
			resp, err := (*pb.WorkloadServiceListVolumesResponse)(nil), errors.New("not asked") // if the call panics
			defer func() {
				onNode := func(selector string) bool { return s.Broker.MatchSpecificity(selector, workloadDpType, p) > 0 }
				lines[i] = volumeLines(p.CommonName(), req.Volume, desired, onNode, resp, err)
			}()
			resp, err = pb.NewWorkloadServiceClient(rpc.NewTrsfStreamSource(p.Streams(), s.Logger)).ListVolumes(ctx, &wkt.Empty{})
		})
	}
	wg.Wait()
	return &pbaccess.ResourceContainerActionVolumesResponseDTO{Entries: slices.Concat(lines...)}, nil
}

// workloadNodes is the connected workload nodes that selector picks ("" = all), by name.
func (s *Service) workloadNodes(selector string) []*peer.Peer {
	nodes := slices.Clone(s.Broker.List(workloadDpType))
	if selector != "" {
		nodes = slices.DeleteFunc(nodes, func(p *peer.Peer) bool { return s.Broker.MatchSpecificity(selector, workloadDpType, p) <= 0 })
	}
	slices.SortFunc(nodes, func(a, b *peer.Peer) int { return cmp.Compare(a.CommonName(), b.CommonName()) })
	return nodes
}

// volumeUsers splits the declared containers that use volume into those declared on the
// node (onNode) and the others. What counts is the declaration here, not what the node
// was sent: a container can be withheld from it, or its push be pending.
func volumeUsers(desired []*pbaccess.ResourceContainerActionGetResponseDTO, onNode func(selector string) bool, volume string) (here, elsewhere []*pbaccess.ResourceContainerActionGetResponseDTO) {
	for _, c := range desired {
		switch {
		case !slices.Contains(workload.VolumeNames(c.Volumes, c.EnvFiles), volume):
		case onNode(c.Node):
			here = append(here, c)
		default:
			elsewhere = append(elsewhere, c)
		}
	}
	byName := func(a, b *pbaccess.ResourceContainerActionGetResponseDTO) int {
		return cmp.Compare(a.Name, b.Name)
	}
	slices.SortFunc(here, byName)
	slices.SortFunc(elsewhere, byName)
	return here, elsewhere
}

func containerNames(cs []*pbaccess.ResourceContainerActionGetResponseDTO) string {
	names := make([]string, len(cs))
	for i, c := range cs {
		names[i] = c.Name
	}
	return strings.Join(names, ", ")
}

// volumeLines is one node's lines of Volumes, for the volume only unless that is "".
func volumeLines(node, only string, desired []*pbaccess.ResourceContainerActionGetResponseDTO, onNode func(selector string) bool, resp *pb.WorkloadServiceListVolumesResponse, err error) []string {
	if err != nil {
		return []string{fmt.Sprintf("%s: ERROR %v", node, err)}
	}
	var lines []string
	for _, v := range resp.Volumes {
		if only != "" && v.Name != only {
			continue
		}
		line := node + " " + v.Name + ": "
		if v.Leftover != "" {
			switch {
			case v.Deleting:
				line += "deleted, its files are being removed from " + v.Leftover
			default:
				line += fmt.Sprintf("deleted, but files are left in %s: %s", v.Leftover, cmp.Or(v.DeleteError, "the agent stopped while it removed them"))
			}
			lines = append(lines, printable(line+useNote(v)))
			continue
		}
		here, elsewhere := volumeUsers(desired, onNode, v.Name)
		switch {
		case len(here) > 0:
			line += "declared by " + containerNames(here)
		case len(v.UsedBy) > 0:
			line += "not declared, but in use on the node by " + strings.Join(v.UsedBy, ", ")
		default:
			line += "orphaned"
		}
		if v.LastGivenUnixMs != 0 {
			line += fmt.Sprintf(" given to %s at %s", v.LastContainer, dropTime(v.LastGivenUnixMs))
		}
		if v.CreatedUnixMs != 0 {
			line += " created " + dropTime(v.CreatedUnixMs)
		}
		line += useNote(v)
		if v.Problem != "" {
			line += " (" + v.Problem + ")"
		}
		if len(here) == 0 {
			for _, c := range elsewhere {
				line += fmt.Sprintf(" (%s, declared on %s, uses a volume of this name there; this data did not move)", c.Name, c.Node)
			}
		}
		lines = append(lines, printable(line))
	}
	return lines
}

// permitDeletion asks the agent for the permit that DeleteVolume of volume needs.
func permitDeletion(ctx context.Context, agent pb.WorkloadServiceClient, volume string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, permitVolumeTimeout)
	defer cancel()
	resp, err := agent.PermitVolumeDeletion(ctx, &pb.WorkloadServicePermitVolumeDeletionRequest{Name: volume})
	if refused := (*rpc.RPCError)(nil); errors.As(err, &refused) && refused.Status == framewire.RPCStatus_Unimplemented {
		return "", fmt.Errorf("the node's agent is too old to refuse a deletion that reaches it late; update it: %w", err)
	}
	if err != nil {
		return "", err
	}
	return resp.Permit, nil
}

// DeleteVolume deletes one volume of one connected workload node with its data
// (WorkloadService.DeleteVolume). It is refused while a container declared on the node
// uses the volume; the node refuses it too while anything there does. No error = the
// volume is gone, whatever is left of its files (the note says so): the change records
// have the outcome only.
//
// req.Node has to name the node. A "*" could pick just one too, while the others are not
// connected, and not the one that the caller has in mind.
func (s *Service) DeleteVolume(ctx context.Context, req *pbaccess.ResourceContainerActionDeleteVolumeArgsDTO) (*pbaccess.ResourceContainerActionDeleteVolumeResponseDTO, error) {
	if req.Volume == "" || req.Node == "" {
		return nil, errors.New("name the volume and its node")
	}
	nodes := slices.DeleteFunc(s.workloadNodes(req.Node), func(p *peer.Peer) bool {
		return s.Broker.MatchSpecificity(req.Node, workloadDpType, p) != 3 // this exact node
	})
	if len(nodes) != 1 {
		names := make([]string, len(nodes))
		for i, p := range nodes {
			names[i] = p.CommonName()
		}
		return nil, fmt.Errorf("node %q names %d connected workload nodes, want one (its CommonName, workload/<node> or <node>): %s", req.Node, len(nodes), cmp.Or(strings.Join(names, ", "), "none"))
	}
	p := nodes[0]
	done, err := s.beginDelete(volumeOnNode{p.CommonName(), req.Volume})
	if err != nil {
		return nil, err
	}
	defer func() { done() }()
	agent := pb.NewWorkloadServiceClient(rpc.NewTrsfStreamSource(p.Streams(), s.Logger))
	permit, err := permitDeletion(ctx, agent, req.Volume)
	if err != nil {
		return nil, fmt.Errorf("%s: nothing was deleted: %w", p.CommonName(), err)
	}
	// Not cut short when the caller leaves: the agent does not see that and may still
	// delete, so the volume has to stay refused to Apply (beginDelete) until it cannot.
	// The time counts from the permit, as the agent's does, which began earlier.
	until := time.Now().Add(deleteVolumeTimeout)
	ctx, cancel := context.WithDeadline(context.WithoutCancel(ctx), until)
	defer cancel()
	resp, err := agent.DeleteVolume(ctx, &pb.WorkloadServiceDeleteVolumeRequest{Name: req.Volume, Permit: permit})
	if err != nil {
		if refused := (*rpc.RPCError)(nil); !errors.As(err, &refused) {
			// A connection that is lost ends the call early, but not what the agent does.
			if left := time.Until(until); left > 0 {
				release := done
				done = func() { time.AfterFunc(left, release) }
			}
			return nil, fmt.Errorf("%s: no answer, the volume may have been deleted (container volumes shows it): %w", p.CommonName(), err)
		}
		return nil, fmt.Errorf("%s: %w", p.CommonName(), err)
	}
	note := fmt.Sprintf("%s: volume %s deleted", p.CommonName(), req.Volume)
	switch {
	case resp.Left != "":
		note += ", but " + printable(resp.Left)
	case resp.Unfinished:
		note += "; its files are still being removed (container volumes shows when they are gone)"
	}
	return &pbaccess.ResourceContainerActionDeleteVolumeResponseDTO{Note: note}, nil
}
