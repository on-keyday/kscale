package reconcile

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/on-keyday/kscale/dpbroker"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/edgecertificate"
)

// EdgeCertificateDesired is the declared edge_certificates (edgecertificate.Handlers).
type EdgeCertificateDesired interface {
	Desired() []*pbaccess.ResourceEdgeCertificateActionGetResponseDTO
	OnChange(func())
}

// nodeFileSpecificity is dpbroker.MatchSelector for a node_file selector, which may also
// be "*/*": every node, as dpbroker.ResolveAll has it.
func nodeFileSpecificity(selector, dpType, commonName string) int {
	if selector == "*/*" {
		selector = "*"
	}
	return dpbroker.MatchSelector(selector, dpType, commonName)
}

// nodeFileFor is what the node_file entries declare for one file of a node.
type nodeFileFor struct {
	item     *pbaccess.ResourceNodeFileActionGetResponseDTO // the most specific; one of them on a tie
	names    []string                                       // the entries as specific as item, item's included
	conflict error                                          // why it cannot be delivered
}

// nodeFilesFor returns the files node_file declares for a node, by the name the agent
// stores them under (save_as's last path element). The most specific entry of a file
// applies, as in dpObjectsForNode; equally specific ones are a conflict unless they name
// the same cplane_file. So is a file an edge_certificate keeps on the node: the
// certificate wins, since the file holds its key and must stay unreadable to others.
func nodeFilesFor(items []*pbaccess.ResourceNodeFileActionGetResponseDTO, certs []*pbaccess.ResourceEdgeCertificateActionGetResponseDTO, dpType, commonName string) map[string]nodeFileFor {
	type pick struct {
		spec  int
		items []*pbaccess.ResourceNodeFileActionGetResponseDTO
	}
	best := map[string]pick{}
	for _, item := range items {
		spec := nodeFileSpecificity(item.Node, dpType, commonName)
		if spec == 0 {
			continue
		}
		name := filepath.Base(item.SaveAs)
		switch cur := best[name]; {
		case spec > cur.spec:
			best[name] = pick{spec, []*pbaccess.ResourceNodeFileActionGetResponseDTO{item}}
		case spec == cur.spec:
			best[name] = pick{spec, append(cur.items, item)}
		}
	}
	out := make(map[string]nodeFileFor, len(best))
	for name, p := range best {
		slices.SortFunc(p.items, func(a, b *pbaccess.ResourceNodeFileActionGetResponseDTO) int { return strings.Compare(a.Name, b.Name) })
		f := nodeFileFor{item: p.items[0], names: nodeFileNames(p.items)}
		if f.conflict = certificateConflict(f.item, certs, dpType); f.conflict == nil && slices.ContainsFunc(p.items, func(o *pbaccess.ResourceNodeFileActionGetResponseDTO) bool {
			return filepath.Base(o.CplaneFile) != filepath.Base(f.item.CplaneFile)
		}) {
			f.conflict = fmt.Errorf("node_file entries %q name this file equally specifically", f.names)
		}
		out[name] = f
	}
	return out
}

// certificateConflict is the error of an entry for a file that an edge_certificate keeps on
// nodes of dpType, nil for any other.
func certificateConflict(item *pbaccess.ResourceNodeFileActionGetResponseDTO, certs []*pbaccess.ResourceEdgeCertificateActionGetResponseDTO, dpType string) error {
	if cert := certificateOf(certs, dpType, filepath.Base(item.SaveAs)); cert != "" {
		return fmt.Errorf("node_file %s: edge_certificate %s keeps this file on the node", item.Name, cert)
	}
	return nil
}

func nodeFileNames(items []*pbaccess.ResourceNodeFileActionGetResponseDTO) []string {
	names := make([]string, 0, len(items))
	for _, item := range items {
		names = append(names, item.Name)
	}
	return names
}

// certificateOf returns the edge_certificate delivered to nodes of dpType as name, or "".
func certificateOf(certs []*pbaccess.ResourceEdgeCertificateActionGetResponseDTO, dpType, name string) string {
	if dpbroker.Matches("popcache", dpType) {
		for _, c := range certs {
			if edgecertificate.FileName(c.Name) == name {
				return c.Name
			}
		}
	}
	return ""
}

// FileOwner returns what declares file on the connected node ("node_file motd",
// "edge_certificate site"; several node_file entries if they conflict), or "". Its next check would undo what anything else
// does to the file, so whoever is asked to write or remove it refuses.
func FileOwner(broker *dpbroker.Broker, nodeFiles NodeFileDesired, certs EdgeCertificateDesired, commonName, file string) string {
	name := filepath.Base(file)
	for _, n := range broker.Nodes() {
		if n.CommonName != commonName {
			continue
		}
		if cert := certificateOf(certs.Desired(), n.DpType, name); cert != "" {
			return "edge_certificate " + cert
		}
		if f, ok := nodeFilesFor(nodeFiles.Desired(), nil, n.DpType, commonName)[name]; ok {
			return "node_file " + strings.Join(f.names, ", ")
		}
	}
	return ""
}
