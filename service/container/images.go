package container

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	pb "github.com/on-keyday/kscale/protobuf/proto"
)

// statusOf is what the node says about the container; nil = nothing.
func (st *nodeState) statusOf(name string) *pb.WorkloadServiceContainerStatus {
	for _, a := range st.reported {
		if a.Name == name {
			return a
		}
	}
	return nil
}

// imageLines is the images field of a container: "<node>: <image>" for each node
// it is declared on and has a container, or could not be asked.
//
// The lines come in the order of the node name each one starts with, not the order
// the nodes connected: the same fleet answers get and list the same way every time,
// so what is listed can be compared with the answer before.
func imageLines(name string, states []nodeState) []string {
	var lines []string
	for i := range states {
		st := &states[i]
		d := st.desired[name]
		if d == nil {
			continue
		}
		if st.err != nil {
			lines = append(lines, fmt.Sprintf("%s: ERROR %v", st.node, st.err))
			continue
		}
		a := st.statusOf(name)
		if a == nil || a.ContainerId == "" {
			continue
		}
		line := st.node + ": " + cmp.Or(imageName(a), "unknown (not reported by the node)")
		if a.Image != d.Image {
			line += fmt.Sprintf(" (from %s, not the declared image)", a.Image)
		}
		lines = append(lines, line)
	}
	slices.Sort(lines)
	return lines
}

// imageName names the image a container was made from; "" = the node does not say.
func imageName(a *pb.WorkloadServiceContainerStatus) string {
	if a.ImageDigest == "" && a.ImageId != "" {
		return "image ID " + a.ImageId
	}
	return a.ImageDigest
}

// ranImage is the image that one node made a container from.
type ranImage struct {
	node, arch string
	name       string // imageName
	digest, id string // digest: without the repository
}

// same: the two agree on the digest or on the ID. Neither alone tells: the ID
// differs between the platforms of one multi-platform image, and the digest between
// two pushes of an index that left this platform's image as it was.
func (r *ranImage) same(o *ranImage) bool {
	return r.digest != "" && r.digest == o.digest || r.id != "" && r.id == o.id
}

// imageDiff is one line for each container that nodes made from different images
// although its declared image is the same: the tag led elsewhere when they pulled.
// A node that runs another image than the declared one is left out (nodeDiff has
// it), and so is one that does not say what it runs.
func imageDiff(states []nodeState) []string {
	ran := map[string][]*ranImage{} // by container
	images := map[string]string{}   // by container, the declared one
	for i := range states {
		st := &states[i]
		for name, d := range st.desired {
			a := st.statusOf(name)
			if a == nil || a.ContainerId == "" || a.Image != d.Image || imageName(a) == "" {
				continue
			}
			_, digest, _ := strings.Cut(a.ImageDigest, "@") // from whichever repository
			images[name] = d.Image
			ran[name] = append(ran[name], &ranImage{node: st.node, arch: st.arch, name: imageName(a), digest: digest, id: a.ImageId})
		}
	}
	var lines []string
	for name, rs := range ran {
		groups := imageGroups(rs)
		if len(groups) < 2 {
			continue
		}
		parts := make([]string, len(groups))
		for i, g := range groups {
			nodes := make([]string, len(g))
			for j, r := range g {
				nodes[j] = r.node
			}
			slices.Sort(nodes)
			parts[i] = groupName(g) + " on " + strings.Join(nodes, ", ")
		}
		slices.Sort(parts)
		lines = append(lines, fmt.Sprintf("%s: image %s is not the same on all nodes: %s", name, images[name], strings.Join(parts, "; ")))
	}
	slices.Sort(lines)
	return lines
}

// imageGroups splits rs by image; one group = all can have the same one.
//
// Nodes connected through others that are the same as both have the same image as
// far as can be told: the ones between show that an index changed for another
// platform only. Unless two of one architecture differ, which is no question of
// platforms: then the nodes are split by what each reports.
func imageGroups(rs []*ranImage) [][]*ranImage {
	var groups [][]*ranImage
	for _, r := range rs {
		joined := []*ranImage{r}
		var others [][]*ranImage
		for _, g := range groups {
			if slices.ContainsFunc(g, r.same) {
				joined = append(joined, g...)
			} else {
				others = append(others, g)
			}
		}
		groups = append(others, joined)
	}
	var out [][]*ranImage
	for _, g := range groups {
		differ := slices.ContainsFunc(g, func(r *ranImage) bool {
			return slices.ContainsFunc(g, func(o *ranImage) bool { return r.arch != "" && r.arch == o.arch && !r.same(o) })
		})
		if !differ {
			out = append(out, g)
			continue
		}
		byName := map[string][]*ranImage{}
		for _, r := range g {
			key := cmp.Or(r.digest, r.id)
			byName[key] = append(byName[key], r)
		}
		for _, part := range byName {
			out = append(out, part)
		}
	}
	return out
}

// groupName names a group by a digest if one of its nodes reports one.
func groupName(g []*ranImage) string {
	first := slices.MinFunc(g, func(a, b *ranImage) int {
		if (a.digest == "") != (b.digest == "") {
			if a.digest == "" {
				return 1
			}
			return -1
		}
		return strings.Compare(a.name, b.name)
	})
	return first.name
}
