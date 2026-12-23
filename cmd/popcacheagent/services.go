package main

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/popcache/control"
	"github.com/on-keyday/kscale/popcache/server"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/protobuf/wkt"
)

// popcacheServices are the agent's own RPC services and the record of what the
// control plane set through them, from which an agent that starts without the
// control plane serves again (dataplane.ServiceRecord).
//
// Not in the record, because the disk has it: the files in the file store that
// the config names (certificates, wasm binaries). A restore uses them as they are
// then, as a push after a restart would. Lost with the process: the cache and
// the wasm modules' state.
type popcacheServices struct {
	record  *dataplane.ServiceRecord
	control *popcacheControl
	wasm    *recordedWasm
}

func newPopcacheServices(c *control.Controller) *popcacheServices {
	s := &popcacheServices{}
	s.record = dataplane.NewServiceRecord(s.replay)
	s.control = &popcacheControl{
		c:      c,
		config: dataplane.NewSection[pb.PopcacheControlServiceApplyConfigRequest](s.record, "popcache_config"),
		sites:  dataplane.NewSection[pb.PopcacheControlServiceSetSitesRequest](s.record, "edge_sites"),
	}
	s.wasm = &recordedWasm{
		WasmServiceServer: c.Server().WasmService(),
		modules:           dataplane.NewSection[[]*pb.WasmServiceRegisterRequest](s.record, "wasm_modules"),
	}
	return s
}

// replay applies what was recorded. A module that does not register stops it, and
// the node does not start: the control plane does not start such a node either,
// and a module may be what refuses requests. A site's certificate that does not
// load is that site's alone, also as with the control plane.
func (s *popcacheServices) replay(ctx context.Context, ac *dataplane.AppliedConfig) error {
	config, ok, err := s.control.config.Applied(ac)
	if err != nil {
		return err
	}
	if ok {
		if err := s.control.apply(&config); err != nil {
			return fmt.Errorf("popcache config: %w", err)
		}
	}
	sites, ok, err := s.control.sites.Applied(ac)
	if err != nil {
		return err
	}
	if ok {
		s.control.setSites(&sites) // logs what does not load
	}
	modules, _, err := s.wasm.modules.Applied(ac)
	if err != nil {
		return err
	}
	for _, m := range modules {
		if _, err := s.wasm.WasmServiceServer.Register(ctx, m); err != nil {
			return fmt.Errorf("wasm module %d: %w", m.Id, err)
		}
	}
	s.control.c.MarkRestored()
	return nil
}

// recordedWasm is the edge computer's WasmService with the registered modules
// recorded.
type recordedWasm struct {
	pb.WasmServiceServer
	modules *dataplane.Section[[]*pb.WasmServiceRegisterRequest]
}

func (s *recordedWasm) Register(ctx context.Context, req *pb.WasmServiceRegisterRequest) (*wkt.Empty, error) {
	return &wkt.Empty{}, s.modules.Record(func() error {
		_, err := s.WasmServiceServer.Register(ctx, req)
		return err
	}, func(ms *[]*pb.WasmServiceRegisterRequest) {
		for i, m := range *ms {
			if m.Id == req.Id {
				(*ms)[i] = req
				return
			}
		}
		*ms = append(*ms, req)
	})
}

func (s *recordedWasm) Unregister(ctx context.Context, req *pb.WasmServiceUnregisterRequest) (*wkt.Empty, error) {
	return &wkt.Empty{}, s.modules.Record(func() error {
		_, err := s.WasmServiceServer.Unregister(ctx, req)
		return err
	}, func(ms *[]*pb.WasmServiceRegisterRequest) {
		*ms = slices.DeleteFunc(*ms, func(m *pb.WasmServiceRegisterRequest) bool { return m.Id == req.Id })
	})
}

// popcacheControl serves PopcacheControlService, bridging each setter onto the
// popcache controller (parsing the string-typed port/bool args). config holds the
// last value of every setting, whichever call set it.
type popcacheControl struct {
	pb.UnimplementedPopcacheControlServiceServer
	c      *control.Controller
	config *dataplane.Section[pb.PopcacheControlServiceApplyConfigRequest]
	sites  *dataplane.Section[pb.PopcacheControlServiceSetSitesRequest]
}

// set applies and records one setting that cannot fail.
func (s *popcacheControl) set(apply func(), update func(*pb.PopcacheControlServiceApplyConfigRequest)) (*wkt.Empty, error) {
	return &wkt.Empty{}, s.config.Record(func() error { apply(); return nil }, update)
}

func (s *popcacheControl) SetCertPath(ctx context.Context, req *pb.PopcacheControlServiceSetCertPathRequest) (*wkt.Empty, error) {
	return s.set(func() { s.c.SetCertPath(req.Path) }, func(c *pb.PopcacheControlServiceApplyConfigRequest) { c.CertPath = req.Path })
}
func (s *popcacheControl) SetKeyPath(ctx context.Context, req *pb.PopcacheControlServiceSetKeyPathRequest) (*wkt.Empty, error) {
	return s.set(func() { s.c.SetKeyPath(req.Path) }, func(c *pb.PopcacheControlServiceApplyConfigRequest) { c.KeyPath = req.Path })
}
func (s *popcacheControl) SetHttpPort(ctx context.Context, req *pb.PopcacheControlServiceSetHttpPortRequest) (*wkt.Empty, error) {
	return s.setPort(req.Port, s.c.SetHttpPort, func(c *pb.PopcacheControlServiceApplyConfigRequest, p uint32) { c.Port = p })
}
func (s *popcacheControl) SetHttpsPort(ctx context.Context, req *pb.PopcacheControlServiceSetHttpsPortRequest) (*wkt.Empty, error) {
	return s.setPort(req.Port, s.c.SetHttpsPort, func(c *pb.PopcacheControlServiceApplyConfigRequest, p uint32) { c.HttpsPort = p })
}
func (s *popcacheControl) SetHttp3Port(ctx context.Context, req *pb.PopcacheControlServiceSetHttp3PortRequest) (*wkt.Empty, error) {
	return s.setPort(req.Port, s.c.SetHttp3Port, func(c *pb.PopcacheControlServiceApplyConfigRequest, p uint32) { c.Http3Port = p })
}
func (s *popcacheControl) SetOrigin(ctx context.Context, req *pb.PopcacheControlServiceSetOriginRequest) (*wkt.Empty, error) {
	return &wkt.Empty{}, s.config.Record(func() error { return s.c.SetOrigin(req.Origin) },
		func(c *pb.PopcacheControlServiceApplyConfigRequest) { c.Origin = req.Origin })
}

// ApplyConfig is the combined setter the popcache_config reconcile drives: set
// origin and/or HTTP port in one call (empty/zero leaves a setting unchanged).
func (s *popcacheControl) ApplyConfig(ctx context.Context, req *pb.PopcacheControlServiceApplyConfigRequest) (*wkt.Empty, error) {
	return &wkt.Empty{}, s.config.Record(func() error {
		if err := s.apply(req); err != nil {
			return err
		}
		s.c.ConfigPushed()
		return nil
	}, func(c *pb.PopcacheControlServiceApplyConfigRequest) { mergeConfig(c, req) })
}

// mergeConfig sets in c what apply(req) sets on the node.
func mergeConfig(c, req *pb.PopcacheControlServiceApplyConfigRequest) {
	next := *req
	next.Origin = cmp.Or(req.Origin, c.Origin)
	next.Port = cmp.Or(req.Port, c.Port)
	next.HttpsPort = cmp.Or(req.HttpsPort, c.HttpsPort)
	next.Http3Port = cmp.Or(req.Http3Port, c.Http3Port)
	next.CertPath = cmp.Or(req.CertPath, c.CertPath)
	next.KeyPath = cmp.Or(req.KeyPath, c.KeyPath)
	*c = next
}

func (s *popcacheControl) apply(req *pb.PopcacheControlServiceApplyConfigRequest) error {
	if req.Origin != "" {
		if err := s.c.SetOrigin(req.Origin); err != nil {
			return err
		}
	}
	if req.Port != 0 {
		s.c.SetHttpPort(uint16(req.Port))
	}
	if req.HttpsPort != 0 {
		s.c.SetHttpsPort(uint16(req.HttpsPort))
	}
	if req.Http3Port != 0 {
		s.c.SetHttp3Port(uint16(req.Http3Port))
	}
	// TLS cert/key paths: declarative + reconciled, so they're re-applied on every
	// reconnect (an agent restart no longer forgets where its cert is — the file
	// persists on disk, the path comes back from the desired state). Set separately
	// from ACME, which only delivers the cert file to that path.
	certChanged := false
	if req.CertPath != "" {
		s.c.SetCertPath(req.CertPath)
		certChanged = true
	}
	if req.KeyPath != "" {
		s.c.SetKeyPath(req.KeyPath)
		certChanged = true
	}
	if certChanged {
		// Pick up the new path on an already-running server; a not-yet-started one
		// loads it when it starts, so a "not running" error here is fine to ignore.
		_ = s.c.ReloadTlsCert()
	}
	// qlog is a declarative bool — the desired value is authoritative, so always apply.
	s.c.SetQlogEnabled(req.QlogEnabled)
	// Declarative like qlog: always apply (0 = built-in default), so removing the
	// knobs from the desired config resets the node.
	s.c.SetWasmComputeBudgets(req.WasmComputeDefaultMs, req.WasmComputeMaxMs)
	return nil
}

// SetSites replaces the node's declared sites (edge_site). A certificate that
// does not load is reported for its site and fails neither the call nor the others.
func (s *popcacheControl) SetSites(ctx context.Context, req *pb.PopcacheControlServiceSetSitesRequest) (*pb.PopcacheControlServiceSetSitesResponse, error) {
	var resp *pb.PopcacheControlServiceSetSitesResponse
	err := s.sites.Record(func() error { resp = s.setSites(req); return nil },
		func(c *pb.PopcacheControlServiceSetSitesRequest) { *c = *req })
	return resp, err
}

func (s *popcacheControl) setSites(req *pb.PopcacheControlServiceSetSitesRequest) *pb.PopcacheControlServiceSetSitesResponse {
	sites := make([]server.Site, 0, len(req.Sites))
	for _, e := range req.Sites {
		sites = append(sites, server.Site{Hostname: e.Hostname, CertPath: e.CertPath, KeyPath: e.KeyPath})
	}
	resp := &pb.PopcacheControlServiceSetSitesResponse{}
	for host, err := range s.c.SetSites(sites) {
		resp.Failures = append(resp.Failures, &pb.EdgeSiteFailure{Hostname: host, Reason: err.Error()})
	}
	return resp
}
func (s *popcacheControl) SetQlogEnabled(ctx context.Context, req *pb.PopcacheControlServiceSetQlogEnabledRequest) (*wkt.Empty, error) {
	b, err := strconv.ParseBool(req.Enabled)
	if err != nil {
		return nil, fmt.Errorf("popcacheagent: invalid qlog enabled %q: %w", req.Enabled, err)
	}
	return s.set(func() { s.c.SetQlogEnabled(b) }, func(c *pb.PopcacheControlServiceApplyConfigRequest) { c.QlogEnabled = b })
}
func (s *popcacheControl) ReloadTlsCert(ctx context.Context, _ *wkt.Empty) (*wkt.Empty, error) {
	return &wkt.Empty{}, s.c.ReloadTlsCert()
}

// SourceVerdicts returns the addresses this node's wasm modules asked to block.
func (s *popcacheControl) SourceVerdicts(context.Context, *wkt.Empty) (*pb.PopcacheControlServiceSourceVerdictsResponse, error) {
	resp := &pb.PopcacheControlServiceSourceVerdictsResponse{}
	for _, v := range s.c.Server().SourceVerdicts() {
		resp.Verdicts = append(resp.Verdicts, &pb.SourceVerdict{
			Address: v.Addr.String(), ExpiresUnix: v.Expires.Unix(), ModuleId: v.ModuleID, Reason: v.Reason,
		})
	}
	return resp, nil
}

func (s *popcacheControl) setPort(raw string, set func(uint16), record func(*pb.PopcacheControlServiceApplyConfigRequest, uint32)) (*wkt.Empty, error) {
	n, err := strconv.ParseUint(raw, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("popcacheagent: invalid port %q: %w", raw, err)
	}
	return s.set(func() { set(uint16(n)) }, func(c *pb.PopcacheControlServiceApplyConfigRequest) { record(c, uint32(n)) })
}
