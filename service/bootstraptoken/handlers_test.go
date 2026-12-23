package bootstraptoken

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

func TestListAndRevokeByID(t *testing.T) {
	ctx := context.Background()
	secret := []byte("0123456789abcdef")
	id := ca.BootstrapTokenID(secret)
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	token := ca.BootstrapTokenInfo{ID: id, State: ca.BootstrapTokenUsed, App: "net", CommonNameSuffix: ".net.test", IssuedAt: at, ExpiresAt: at.Add(time.Minute), UsedBy: "n1.net.test", UsedAt: at}
	var revoked []string
	h := &Handlers{
		Domain:   "test",
		Generate: func(time.Duration, string, string, time.Duration) ([]byte, error) { return secret, nil },
		Tokens:   func() []ca.BootstrapTokenInfo { return []ca.BootstrapTokenInfo{token} },
		Token:    func(got string) (ca.BootstrapTokenInfo, bool) { return token, got == id },
		RevokeToken: func(got string) (ca.BootstrapTokenInfo, error) {
			if got != id {
				return ca.BootstrapTokenInfo{}, errors.New("unknown")
			}
			revoked = append(revoked, got)
			return token, nil
		},
	}
	issued, err := h.Issue(ctx, &pbaccess.ResourceBootstrapTokenActionIssueArgsDTO{Domain: "net.test"})
	if err != nil || issued.Id != id {
		t.Fatalf("Issue = %+v, %v", issued, err)
	}
	list, err := h.List(ctx, &pbaccess.ResourceBootstrapTokenActionListArgsDTO{})
	if err != nil || len(list.Items) != 1 {
		t.Fatalf("List = %+v, %v", list, err)
	}
	i := list.Items[0]
	if i.Id != id || i.State != "used" || i.AppName != "net" || i.CommonNameSuffix != ".net.test" || !i.ExpiresAt.Equal(token.ExpiresAt) ||
		i.UsedBy != "n1.net.test" || i.UsedAt != "2030-01-02T03:04:05Z" || i.RevokedAt != "" {
		t.Fatalf("listed %+v", i)
	}
	b, err := json.Marshal(list)
	if err != nil || strings.Contains(string(b), base64.StdEncoding.EncodeToString(secret)) || strings.Contains(string(b), string(secret)) {
		t.Fatalf("the list holds the secret, or: %v", err)
	}
	if got, err := h.Get(ctx, &pbaccess.ResourceBootstrapTokenActionGetArgsDTO{Id: id}); err != nil || got.Id != id {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	if _, err := h.Get(ctx, &pbaccess.ResourceBootstrapTokenActionGetArgsDTO{Id: "0011223344556677"}); err == nil || !strings.Contains(err.Error(), "0011223344556677") {
		t.Fatalf("Get of an unknown id: %v", err)
	}
	// The token given as the id: the error does not repeat it.
	if _, err := h.Get(ctx, &pbaccess.ResourceBootstrapTokenActionGetArgsDTO{Id: issued.Token}); !errors.Is(err, errNotAnID) || strings.Contains(err.Error(), issued.Token) {
		t.Fatalf("Get by the token: %v", err)
	}

	for _, req := range []*pbaccess.ResourceBootstrapTokenActionRevokeArgsDTO{{Id: id}, {Token: issued.Token}} {
		resp, err := h.Revoke(ctx, req)
		if err != nil || resp.Id != id || resp.UsedBy != "n1.net.test" {
			t.Fatalf("Revoke(%+v) = %+v, %v", req, resp, err)
		}
	}
	if len(revoked) != 2 {
		t.Fatalf("revoked %v", revoked)
	}
	for _, req := range []*pbaccess.ResourceBootstrapTokenActionRevokeArgsDTO{{}, {Id: id, Token: issued.Token}, {Token: "not base64!"}} {
		if _, err := h.Revoke(ctx, req); err == nil {
			t.Errorf("Revoke(%+v) succeeded", req)
		}
	}
}
