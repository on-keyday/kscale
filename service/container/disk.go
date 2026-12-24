package container

import (
	"fmt"
	"slices"

	pb "github.com/on-keyday/kscale/protobuf/proto"
)

// sizeNote is a size that a node measured: "123", "at least 123 (why not all)",
// "unknown (why)", or "not measured yet" (also from an agent that predates it).
func sizeNote(bytes uint64, measuredAt int64, why string) string {
	switch {
	case measuredAt != 0 && why == "":
		return fmt.Sprint(bytes)
	case measuredAt != 0:
		return fmt.Sprintf("at least %d (%s)", bytes, why)
	case why != "":
		return "unknown (" + why + ")"
	}
	return "not measured yet"
}

// useNote is what a line of Volumes says of the volume's size.
func useNote(v *pb.WorkloadServiceVolume) string {
	if v.MeasuredAtUnixMs == 0 && v.UseError == "" {
		return ""
	}
	return " uses " + sizeNote(v.UsedBytes, v.MeasuredAtUnixMs, v.UseError) + " bytes"
}

// diskLines is the disk_usage field of a container, in bytes:
//
//	<node>: writable layer N, volume V N, volume W N (read-only); limit N; measured T
//
// one line for each node it is declared on and has a container, or could not be asked,
// by the node's name. A node that reports why it has none yet has a line with "no
// container" in place of the writable layer.
func diskLines(name string, states []nodeState) []string {
	var lines []string
	for i := range states {
		st := &states[i]
		if st.desired[name] == nil {
			continue
		}
		if st.err != nil {
			lines = append(lines, fmt.Sprintf("%s: ERROR %v", st.node, st.err))
			continue
		}
		a := st.statusOf(name)
		if a == nil || a.ContainerId == "" && len(a.VolumeUse) == 0 {
			continue
		}
		line := st.node + ": no container"
		if a.ContainerId != "" {
			line = st.node + ": writable layer " + sizeNote(a.WritableLayerBytes, a.WritableLayerMeasuredAtUnixMs, a.WritableLayerError)
		}
		at := a.WritableLayerMeasuredAtUnixMs // the oldest
		for _, v := range a.VolumeUse {
			line += ", volume " + v.Name + " " + sizeNote(v.UsedBytes, v.MeasuredAtUnixMs, v.Error)
			if v.ReadOnly {
				line += " (read-only)"
			}
			if at == 0 || v.MeasuredAtUnixMs != 0 && v.MeasuredAtUnixMs < at {
				at = v.MeasuredAtUnixMs
			}
		}
		if limit := st.desired[name].DiskLimitBytes; limit != 0 {
			line += fmt.Sprintf("; limit %d", limit)
		}
		if at != 0 {
			line += "; measured " + dropTime(at)
		}
		lines = append(lines, printable(line))
	}
	slices.Sort(lines)
	return lines
}
