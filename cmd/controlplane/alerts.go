package main

import (
	"github.com/on-keyday/kscale/alert"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/service/vip"
)

// newAlertEvaluator returns the evaluator with what it takes from the declarations.
func newAlertEvaluator(s *desiredStores, files reconcile.NodeFileContent) *alert.Evaluator {
	objects := reconcile.ObjectDeclarations{
		Balancer: s.l4lbObject, Netdp: s.netdpObject, DpObjects: s.dpObject,
		NodeFiles: s.nodeFile, Certs: s.edgeCert, Files: files,
	}
	assigned := func() (out []string) {
		vips, _ := vip.Assigned{Store: s.vip}.Sets()
		for _, v := range vips {
			out = append(out, v.Vip)
		}
		return out
	}
	return &alert.Evaluator{EdgeCertificates: s.edgeCertRenewer.Statuses, DeclaredObjects: objects.For,
		DeclaredVIPs: assigned}
}
