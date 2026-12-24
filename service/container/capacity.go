package container

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/on-keyday/kscale/dpbroker"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// Whether the containers declared on a node fit into it: the sum of their limits
// against the node's capacity less the declared reserve (docs/container-capacity.md).
// It is shown, never enforced. A limit is a ceiling that most containers never
// reach, so a sum above the capacity can be on purpose; and a refusal would be
// passed by leaving the limit out, which is worse for the node.

// capacityUse is one resource of a node.
type capacityUse struct {
	capacity uint64 // 0 = not reported
	reserved uint64
	declared uint64 // the sum of the containers' limits
	without  uint32 // containers with no limit, which are not in declared
}

// over reports whether declared is more than the node has for containers. An
// unknown capacity is never over.
func (u capacityUse) over() bool {
	return u.capacity > 0 && u.declared > u.capacity-min(u.reserved, u.capacity)
}

// note says that u is over, for people. limit is the name of the limit's field.
func (u capacityUse) note(resource, unit, limit string) string {
	n := fmt.Sprintf("%s: the containers' limits add up to %d %s, more than the %d the node has for them (%d less %d reserved)",
		resource, u.declared, unit, u.capacity-min(u.reserved, u.capacity), u.capacity, u.reserved)
	if u.without > 0 {
		n += fmt.Sprintf("; %d more without %s are not counted", u.without, limit)
	}
	return n
}

// nodeUse is what the containers declared on one node may use of it.
type nodeUse struct {
	memory, cpu capacityUse // bytes, millicores
	containers  uint32
}

func (u nodeUse) over() []string {
	var out []string
	if u.memory.over() {
		out = append(out, u.memory.note("memory", "bytes", "memory_limit_bytes"))
	}
	if u.cpu.over() {
		out = append(out, u.cpu.note("cpu", "millicores", "cpu_limit_millicores"))
	}
	return out
}

// nodeUse sums the limits of the containers whose selector picks node, by the match
// the reconcile pushes with. Every declared container counts: one that is stopped, or
// that the node does not have yet, may run at any time.
func (s *Service) nodeUse(node string) nodeUse {
	var u nodeUse
	if s.HostSpec != nil {
		if spec := s.HostSpec(node); spec != nil {
			u.memory.capacity, u.cpu.capacity = spec.MemoryTotal, uint64(spec.CpuCount)*1000
		}
	}
	if s.Reserved != nil {
		u.memory.reserved, u.cpu.reserved = s.Reserved(node)
	}
	for _, c := range s.Desired() {
		if dpbroker.MatchSelector(c.Node, workloadDpType, node) <= 0 {
			continue
		}
		u.containers++
		u.memory.add(c.MemoryLimitBytes)
		u.cpu.add(uint64(c.CpuLimitMillicores))
	}
	return u
}

// NeedsPodNetwork reports whether a container with a network of its own is declared on
// node: only that needs the node's CNI plugin.
func (s *Service) NeedsPodNetwork(node string) bool {
	return slices.ContainsFunc(s.Desired(), func(c *pbaccess.ResourceContainerActionGetResponseDTO) bool {
		return c.Network == "pod" && dpbroker.MatchSelector(c.Node, workloadDpType, node) > 0
	})
}

// add counts one container's limit. The sum stops at the top: three of the largest
// memory limits would wrap around to a small one.
func (u *capacityUse) add(limit uint64) {
	if limit == 0 {
		u.without++
	} else if limit > math.MaxUint64-u.declared {
		u.declared = math.MaxUint64
	} else {
		u.declared += limit
	}
}

// capacityNotes is what an apply of a container with this selector answers about the
// nodes it targets. Read after the store has the new declaration: it replaces the
// container's former limits in the sum, and of two applies at once the later one
// sees both.
func (s *Service) capacityNotes(selector string) []string {
	if s.HostSpec == nil || s.Nodes == nil {
		return nil
	}
	var notes, unknown []string
	for _, node := range targets(s.Nodes(), selector) {
		u := s.nodeUse(node)
		if u.memory.capacity == 0 || u.cpu.capacity == 0 {
			unknown = append(unknown, node)
		}
		for _, o := range u.over() {
			notes = append(notes, node+": "+o)
		}
	}
	if len(unknown) > 0 {
		notes = append(notes, fmt.Sprintf("not checked on %d node(s) that have reported no capacity (not connected, just connected, or the agent could not read it or predates the report): %s",
			len(unknown), strings.Join(unknown, ", ")))
	}
	return notes
}

// AddCapacity fills in the capacity columns of a workload node's row (node list / get).
func (s *Service) AddCapacity(row *pbaccess.ResourceDataplaneNodeActionGetResponseDTO) {
	if row.DpType != workloadDpType {
		return
	}
	u := s.nodeUse(row.CommonName)
	row.MemoryCapacityBytes, row.CpuCapacityMillicores = u.memory.capacity, u.cpu.capacity
	row.MemoryReservedBytes, row.CpuReservedMillicores = u.memory.reserved, u.cpu.reserved
	row.MemoryDeclaredBytes, row.CpuDeclaredMillicores = u.memory.declared, u.cpu.declared
	row.ContainersDeclared = u.containers
	row.ContainersWithoutMemoryLimit, row.ContainersWithoutCpuLimit = u.memory.without, u.cpu.without
	row.OverCapacity = u.over()
}
