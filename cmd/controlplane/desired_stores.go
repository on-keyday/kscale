package main

import (
	"log/slog"

	"github.com/on-keyday/kscale/desiredstate"
	"github.com/on-keyday/kscale/service/agentmemory"
	"github.com/on-keyday/kscale/service/applyset"
	"github.com/on-keyday/kscale/service/bgpspeaker"
	"github.com/on-keyday/kscale/service/connector"
	"github.com/on-keyday/kscale/service/container"
	"github.com/on-keyday/kscale/service/dnsconfig"
	"github.com/on-keyday/kscale/service/dpobject"
	"github.com/on-keyday/kscale/service/edgecertificate"
	"github.com/on-keyday/kscale/service/edgesite"
	"github.com/on-keyday/kscale/service/expectednode"
	"github.com/on-keyday/kscale/service/iface"
	"github.com/on-keyday/kscale/service/imagepolicy"
	"github.com/on-keyday/kscale/service/l4lbobject"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/service/mtu"
	"github.com/on-keyday/kscale/service/netservice"
	"github.com/on-keyday/kscale/service/nodefile"
	"github.com/on-keyday/kscale/service/openport"
	"github.com/on-keyday/kscale/service/podsubnet"
	"github.com/on-keyday/kscale/service/popcacheconfig"
	"github.com/on-keyday/kscale/service/rolebinding"
	"github.com/on-keyday/kscale/service/routerconfig"
	"github.com/on-keyday/kscale/service/secret"
	"github.com/on-keyday/kscale/service/sourceblock"
	"github.com/on-keyday/kscale/service/vip"
	"github.com/on-keyday/kscale/service/wasmmodule"
	"github.com/on-keyday/kscale/service/workloadnetdpobject"
	"github.com/on-keyday/kscale/service/workloadsecret"
)

// desiredStores are the stores of the declarative resources, whose state desired.dat
// holds. The control plane and `controlplane restore` both take them from here, so a
// restore reads a backup's desired state into every store the control plane has.
type desiredStores struct {
	vip             *vip.Store
	secret          *secret.Store
	iface           *iface.Store
	mtu             *mtu.Handlers
	dnsConfig       *dnsconfig.Handlers
	popcacheConfig  *popcacheconfig.Handlers
	edgeSite        *edgesite.Handlers
	edgeCert        *edgecertificate.Handlers
	edgeCertRenewer *edgecertificate.Renewer
	routerConfig    *routerconfig.Handlers
	wasm            *wasmmodule.Handlers
	openPort        *openport.Handlers
	expectedNode    *expectednode.Handlers
	nodeFile        *nodefile.Handlers
	container       *container.Handlers
	imagePolicy     *imagepolicy.Handlers
	workloadSecret  *workloadsecret.Store
	l4lbObject      *l4lbobject.Handlers
	l4Route         *l4route.Handlers
	sourceBlock     *sourceblock.Handlers
	bgpSpeaker      *bgpspeaker.Handlers
	netService      *netservice.Handlers
	connector       *connector.Handlers
	netdpObject     *workloadnetdpobject.Handlers
	podSubnet       *podsubnet.Handlers
	dpObject        *dpobject.Handlers
	agentMemory     *agentmemory.Handlers
	applySet        *applyset.Handlers
	roleBinding     *rolebinding.Handlers
}

func newDesiredStores() *desiredStores {
	edgeCert := edgecertificate.New()
	return &desiredStores{
		vip:            vip.NewStore(),
		secret:         secret.NewStore(),
		iface:          iface.NewStore(),
		mtu:            mtu.New(),
		dnsConfig:      dnsconfig.New(),
		popcacheConfig: popcacheconfig.New(),
		edgeSite:       edgesite.New(),
		edgeCert:       edgeCert,
		// Without an issuer it only holds the renewal states; run gives it one.
		edgeCertRenewer: edgecertificate.NewRenewer(edgeCert, nil, slog.New(slog.DiscardHandler)),
		routerConfig:    routerconfig.New(),
		wasm:            wasmmodule.New(),
		openPort:        openport.New(),
		expectedNode:    expectednode.New(),
		nodeFile:        nodefile.New(),
		container:       container.New(),
		imagePolicy:     imagepolicy.New(),
		workloadSecret:  workloadsecret.New(),
		l4lbObject:      l4lbobject.New(),
		l4Route:         l4route.New(),
		sourceBlock:     sourceblock.New(),
		bgpSpeaker:      bgpspeaker.New(),
		netService:      netservice.New(),
		connector:       connector.New(),
		netdpObject:     workloadnetdpobject.New(),
		podSubnet:       podsubnet.New(),
		dpObject:        dpobject.New(),
		agentMemory:     agentmemory.New(),
		applySet:        applyset.New(),
		roleBinding:     rolebinding.New(),
	}
}

// register adds the stores to m, in the order they are restored.
func (s *desiredStores) register(m *desiredstate.Manager) {
	m.Register("vip", s.vip)
	m.Register("vip_port_filter", vip.PortFilterPersist{Store: s.vip})
	m.Register("vip_deleted", vip.DeletedPersist{Store: s.vip})
	m.Register("vip_order", vip.OrderPersist{Store: s.vip})
	m.Register("secret", s.secret)
	m.Register("secret_config_id_cursor", secret.CursorPersist{Store: s.secret})
	m.Register("interface", s.iface)
	m.Register("mtu", s.mtu)
	m.Register("dns_config", s.dnsConfig)
	m.Register("popcache_config", s.popcacheConfig)
	m.Register("edge_site", s.edgeSite)
	m.Register("edge_certificate", s.edgeCert)
	m.Register("edge_certificate_renewal", s.edgeCertRenewer)
	m.Register("router_config", s.routerConfig)
	m.Register("wasm_module", s.wasm)
	m.Register("open_port", s.openPort)
	m.Register("expected_node", s.expectedNode)
	m.Register("node_file", s.nodeFile)
	m.Register("container", s.container)
	m.Register("image_policy", s.imagePolicy)
	m.Register("workload_secret", s.workloadSecret)
	m.Register("l4lb_object", s.l4lbObject)
	m.Register("l4_route", l4route.OpenPersist{Handlers: s.l4Route})
	m.Register("l4_route_filtered", l4route.FilteredPersist{Handlers: s.l4Route})
	m.Register("source_block", s.sourceBlock)
	m.Register("bgp_speaker", s.bgpSpeaker)
	m.Register("net_service", s.netService)
	m.Register("connector", s.connector)
	m.Register("workload_netdp_object", s.netdpObject)
	m.Register("pod_subnet", s.podSubnet)
	m.Register("dp_object", s.dpObject)
	m.Register("agent_memory", s.agentMemory)
	m.Register("apply_set", s.applySet)
	m.Register("role_binding", s.roleBinding)
}
