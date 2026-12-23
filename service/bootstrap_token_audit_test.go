package service_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/ca"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service"
	"github.com/on-keyday/kscale/service/bootstraptoken"
)

// The change record of a revoke names the token by its id, however the caller named it,
// and never holds the token.
func TestRevokeIsRecordedWithTheTokenID(t *testing.T) {
	root, ctx, _ := caller(t, "admin")
	secret := []byte("0123456789abcdef")
	token, id := base64.StdEncoding.EncodeToString(secret), ca.BootstrapTokenID(secret)
	rec := newRecorder()
	g := &service.BootstrapTokenGated{
		Inner: &bootstraptoken.Handlers{RevokeToken: func(id string) (ca.BootstrapTokenInfo, error) {
			return ca.BootstrapTokenInfo{ID: id}, nil
		}},
		Controller: access.NewAccessController(predefined.PolicyMap),
		Resource:   predefined.ResourceMap()[predefined.ResourceBootstrapToken],
		Root:       root,
		Audit:      rec,
	}
	for _, c := range []struct {
		name string
		ctx  context.Context
		req  *pbaccess.ResourceBootstrapTokenActionRevokeArgsDTO
		key  string
		want audit.ChangeOutcome
	}{
		{"by token", ctx, &pbaccess.ResourceBootstrapTokenActionRevokeArgsDTO{Token: token}, id, audit.ChangeAllowed},
		{"by id", ctx, &pbaccess.ResourceBootstrapTokenActionRevokeArgsDTO{Id: id}, id, audit.ChangeAllowed},
		{"by token, denied", context.Background(), &pbaccess.ResourceBootstrapTokenActionRevokeArgsDTO{Token: token}, id, audit.ChangeDenied},
		{"both", ctx, &pbaccess.ResourceBootstrapTokenActionRevokeArgsDTO{Id: id, Token: token}, "", audit.ChangeFailed},
		{"the token as the id", ctx, &pbaccess.ResourceBootstrapTokenActionRevokeArgsDTO{Id: token}, "", audit.ChangeFailed},
		{"not a token", ctx, &pbaccess.ResourceBootstrapTokenActionRevokeArgsDTO{Token: "not base64!"}, "", audit.ChangeFailed},
	} {
		_, err := g.Revoke(c.ctx, c.req)
		got := rec.last(t)
		if strings.Contains(fmt.Sprintf("%+v", got), token) {
			t.Errorf("%s: the record holds the token: %+v", c.name, got)
		}
		if got.Key != c.key || got.Outcome != c.want {
			t.Errorf("%s: recorded key %q, outcome %v (%v); want %q, %v", c.name, got.Key, got.Outcome, err, c.key, c.want)
		}
	}
}
