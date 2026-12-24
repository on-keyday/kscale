package main

import (
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/secret"
)

// The config ID of a secret that was deleted before a restart is not the next one handed
// out after it: the cursor is among the stores that the control plane registers.
func TestSecretConfigIDCursorAcrossARestart(t *testing.T) {
	ctx, dir := t.Context(), t.TempDir()
	before := bootCP(t, dir)
	h := &secret.Handlers{Store: before.stores.secret}
	for _, name := range []string{"a", "b"} { // config IDs 0 and 1
		if _, err := h.Apply(ctx, &pbaccess.ResourceSecretActionApplyArgsDTO{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.Delete(ctx, &pbaccess.ResourceSecretActionDeleteArgsDTO{Name: "b"}); err != nil {
		t.Fatal(err)
	}
	before.save(t)

	after := bootCP(t, dir)
	h = &secret.Handlers{Store: after.stores.secret}
	if _, err := h.Apply(ctx, &pbaccess.ResourceSecretActionApplyArgsDTO{Name: "c"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range after.stores.secret.Desired() {
		if !c.AcceptOnly && c.ConfigID != 2 {
			t.Errorf("the new secret has config ID %d, want 2: 1 was the deleted one's", c.ConfigID)
		}
	}
}
