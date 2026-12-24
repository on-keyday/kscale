package dnsconfig

import (
	"context"
	"fmt"

	"github.com/on-keyday/kscale/dns/zoneconf"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// Service composes the generated store with apply-time validation. The control plane
// registers it in place of the bare store; the inner *Handlers is persisted.
type Service struct {
	*Handlers
}

var _ pb.DnsConfigServiceServer = (*Service)(nil)

// Apply refuses what a node with the built-in backend would refuse, before it is stored:
// a node that starts with such an entry has no zone at all. Which backend the nodes have
// is not known here, so this holds for the Cloudflare one too, which ignores nameservers.
func (s *Service) Apply(ctx context.Context, req *pbaccess.ResourceDnsConfigActionApplyArgsDTO) (*pbaccess.ResourceDnsConfigActionApplyResponseDTO, error) {
	if err := zoneconf.Check(uint32(req.Port), req.Domain, req.Nameservers); err != nil {
		return nil, fmt.Errorf("dns_config %q: %w", req.Name, err)
	}
	return s.Handlers.Apply(ctx, req)
}
