package cplanefile

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/desiredstate"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

func newTestHandlers(t *testing.T, inUse func(string) []string) *Handlers {
	t.Helper()
	store, err := NewStore(t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handlers{Store: store, InUse: inUse}
	if _, err := h.Upload(context.Background(), &pbaccess.ResourceCplaneFileActionUploadArgsDTO{FileName: "lb.o", Content: []byte("LB")}); err != nil {
		t.Fatal(err)
	}
	return h
}

func usedBy(file, user string) func(string) []string {
	return func(name string) []string {
		if name == file {
			return []string{user}
		}
		return nil
	}
}

func upload(h *Handlers, name, content string) (*pbaccess.ResourceCplaneFileActionUploadResponseDTO, error) {
	return h.Upload(context.Background(), &pbaccess.ResourceCplaneFileActionUploadArgsDTO{FileName: name, Content: []byte(content)})
}

func TestDeleteRefusesAFileInUse(t *testing.T) {
	h := newTestHandlers(t, usedBy("lb.o", "dp_object lb"))
	_, err := h.Delete(context.Background(), &pbaccess.ResourceCplaneFileActionDeleteArgsDTO{FileName: "lb.o"})
	if err == nil || !strings.Contains(err.Error(), "dp_object lb") {
		t.Fatalf("err = %v, want a refusal naming the user", err)
	}
	if b, err := h.Store.Read("lb.o"); err != nil || string(b) != "LB" {
		t.Fatalf("read after a refused delete = %q, %v", b, err)
	}
}

func TestDeleteRemovesAnUnusedFile(t *testing.T) {
	h := newTestHandlers(t, func(string) []string { return nil })
	if _, err := h.Delete(context.Background(), &pbaccess.ResourceCplaneFileActionDeleteArgsDTO{FileName: "lb.o"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Store.Read("lb.o"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("read after delete: %v, want not-exist", err)
	}
	if blobs := blobNames(t, h.Store); len(blobs) != 0 {
		t.Fatalf("blobs left after deleting the only file: %v", blobs)
	}
}

// A dp_object loads the content its name held when it was applied: an upload must
// not swap that content on every node under it.
func TestUploadRefusesNewContentForAFileInUse(t *testing.T) {
	h := newTestHandlers(t, usedBy("lb.o", "dp_object lb"))
	_, err := upload(h, "lb.o", "LB2")
	if err == nil || !strings.Contains(err.Error(), "dp_object lb") {
		t.Fatalf("err = %v, want a refusal naming the user", err)
	}
	if b, _ := h.Store.Read("lb.o"); string(b) != "LB" {
		t.Fatalf("content after a refused upload = %q, want LB", b)
	}
	// The same content again changes nothing, so it is allowed (an idempotent deploy).
	resp, err := upload(h, "lb.o", "LB")
	if err != nil {
		t.Fatalf("re-upload of the same content: %v", err)
	}
	if resp.Replaced != "" || resp.Sha256 != Digest([]byte("LB")) {
		t.Fatalf("resp = %+v, want unchanged", resp)
	}
	// A new name is how new content gets in.
	if _, err := upload(h, "lb-v2.o", "LB2"); err != nil {
		t.Fatal(err)
	}
}

func TestUploadKeepsThePreviousVersionsAndRestores(t *testing.T) {
	h := newTestHandlers(t, nil)
	var fired []string
	h.Store.OnUpload(func(name string) { fired = append(fired, name) })
	resp, err := upload(h, "lb.o", "LB2")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Replaced != Digest([]byte("LB")) || resp.Sha256 != Digest([]byte("LB2")) || resp.Size != 3 {
		t.Fatalf("resp = %+v", resp)
	}
	// The same content again writes nothing but still fires the callback, so a
	// re-upload re-ships the file as it always did.
	if resp, err := upload(h, "lb.o", "LB2"); err != nil || resp.Replaced != "" {
		t.Fatalf("re-upload = %+v, %v", resp, err)
	}
	if len(fired) != 2 {
		t.Fatalf("OnUpload fired %v, want for both uploads", fired)
	}
	got, err := h.Get(context.Background(), &pbaccess.ResourceCplaneFileActionGetArgsDTO{FileName: "lb.o"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Sha256 != Digest([]byte("LB2")) || got.Size != 3 || got.UploadedAt == "" {
		t.Fatalf("get = %+v", got)
	}
	if len(got.History) != 1 || !strings.HasPrefix(got.History[0], Digest([]byte("LB"))+" size=2 ") {
		t.Fatalf("history = %q", got.History)
	}

	r, err := h.Restore(context.Background(), &pbaccess.ResourceCplaneFileActionRestoreArgsDTO{FileName: "lb.o", Sha256: Digest([]byte("LB"))})
	if err != nil {
		t.Fatal(err)
	}
	if r.Sha256 != Digest([]byte("LB")) || r.Replaced != Digest([]byte("LB2")) {
		t.Fatalf("restore = %+v", r)
	}
	if b, _ := h.Store.Read("lb.o"); string(b) != "LB" {
		t.Fatalf("content after restore = %q", b)
	}
	if len(fired) != 3 {
		t.Fatalf("OnUpload fired %v, want the restore too", fired)
	}
	// History holds each digest once and never the current one: after LB -> LB2 -> LB
	// it is [LB2].
	if e, _ := h.Store.Stat("lb.o"); len(e.History) != 1 || e.History[0].Digest != Digest([]byte("LB2")) {
		t.Fatalf("history after restore = %+v", e.History)
	}
	if _, err := h.Restore(context.Background(), &pbaccess.ResourceCplaneFileActionRestoreArgsDTO{FileName: "lb.o", Sha256: Digest([]byte("never"))}); err == nil {
		t.Fatal("restore of a digest outside the history succeeded")
	}
}

// download gives out the current content or, by its digest, a version the name holds or
// held, and nothing else. A declaration that uses the file does not matter to it.
func TestDownload(t *testing.T) {
	h := newTestHandlers(t, nil)
	if _, err := upload(h, "lb.o", "LB2"); err != nil {
		t.Fatal(err)
	}
	if _, err := upload(h, "other.o", "other"); err != nil {
		t.Fatal(err)
	}
	h.InUse = usedBy("lb.o", "dp_object lb")
	for _, c := range []struct{ name, sha, want string }{
		{"lb.o", "", "LB2"},
		{"dir/lb.o", "", "LB2"}, // reduced to its last element, as upload does
		{"lb.o", Digest([]byte("LB2")), "LB2"},
		{"lb.o", Digest([]byte("LB")), "LB"},
		{"lb.o", Digest([]byte("other")), ""}, // another name's
		{"lb.o", Digest([]byte("LB"))[:len(DigestPrefix)+12], ""},
		{"none.o", "", ""},
		{"none.o", Digest([]byte("LB")), ""},
		{"..", "", ""},
	} {
		resp, err := h.Download(context.Background(), &pbaccess.ResourceCplaneFileActionDownloadArgsDTO{FileName: c.name, Sha256: c.sha})
		if c.want == "" {
			if err == nil {
				t.Errorf("download %q %q = %q, want an error", c.name, c.sha, resp.Content)
			}
			continue
		}
		if err != nil {
			t.Errorf("download %q %q: %v", c.name, c.sha, err)
			continue
		}
		if string(resp.Content) != c.want || resp.Sha256 != Digest([]byte(c.want)) || resp.Size != uint64(len(c.want)) || resp.FileName != "lb.o" {
			t.Errorf("download %q %q = %+v, want %q", c.name, c.sha, resp, c.want)
		}
	}
}

func TestRestoreRefusesAFileInUse(t *testing.T) {
	h := newTestHandlers(t, nil)
	if _, err := upload(h, "lb.o", "LB2"); err != nil {
		t.Fatal(err)
	}
	h.InUse = usedBy("lb.o", "dp_object lb")
	_, err := h.Restore(context.Background(), &pbaccess.ResourceCplaneFileActionRestoreArgsDTO{FileName: "lb.o", Sha256: Digest([]byte("LB"))})
	if err == nil || !strings.Contains(err.Error(), "dp_object lb") {
		t.Fatalf("err = %v, want a refusal", err)
	}
	e, _ := h.Store.Stat("lb.o")
	if e.Current.Digest != Digest([]byte("LB2")) || len(e.History) != 1 || e.History[0].Digest != Digest([]byte("LB")) {
		t.Fatalf("entry after a refused restore = %+v", e)
	}
}

func TestHistoryIsBoundedAndItsBlobsCollected(t *testing.T) {
	store, err := NewStore(t.TempDir(), Options{HistoryDepth: 2})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"v1", "v2", "v3", "v4"} {
		if _, err := store.Put("f", []byte(c), "", PutCondition{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	e, _ := store.Stat("f")
	if e.Current.Digest != Digest([]byte("v4")) || len(e.History) != 2 ||
		e.History[0].Digest != Digest([]byte("v3")) || e.History[1].Digest != Digest([]byte("v2")) {
		t.Fatalf("entry = %+v", e)
	}
	if blobs := blobNames(t, store); len(blobs) != 3 {
		t.Fatalf("blobs = %v, want v2..v4 only", blobs)
	}
}

func TestUploadPreconditions(t *testing.T) {
	h := newTestHandlers(t, nil)
	ctx := context.Background()
	cur := Digest([]byte("LB"))

	_, err := h.Upload(ctx, &pbaccess.ResourceCplaneFileActionUploadArgsDTO{FileName: "lb.o", Content: []byte("X"), ExpectDigest: Digest([]byte("other"))})
	if !desiredstate.IsConflict(err) {
		t.Fatalf("stale expect_digest: err = %v, want a conflict", err)
	}
	_, err = h.Upload(ctx, &pbaccess.ResourceCplaneFileActionUploadArgsDTO{FileName: "lb.o", Content: []byte("X"), ExpectAbsent: true})
	if !desiredstate.IsConflict(err) {
		t.Fatalf("expect_absent on an existing name: err = %v, want a conflict", err)
	}
	if b, _ := h.Store.Read("lb.o"); string(b) != "LB" {
		t.Fatalf("content after refused writes = %q", b)
	}
	if _, err := h.Upload(ctx, &pbaccess.ResourceCplaneFileActionUploadArgsDTO{FileName: "lb.o", Content: []byte("X"), ExpectDigest: cur}); err != nil {
		t.Fatalf("matching expect_digest: %v", err)
	}
	if _, err := h.Upload(ctx, &pbaccess.ResourceCplaneFileActionUploadArgsDTO{FileName: "new.o", Content: []byte("N"), ExpectAbsent: true}); err != nil {
		t.Fatalf("expect_absent on a new name: %v", err)
	}
	if _, err := h.Upload(ctx, &pbaccess.ResourceCplaneFileActionUploadArgsDTO{FileName: "y.o", Content: []byte("Y"), ExpectAbsent: true, ExpectDigest: cur}); err == nil || desiredstate.IsConflict(err) {
		t.Fatalf("both preconditions: err = %v, want an argument error", err)
	}
	// The short form a node reports (12 hex) can never match: an argument error, not
	// a conflict a retry could clear.
	if _, err := h.Upload(ctx, &pbaccess.ResourceCplaneFileActionUploadArgsDTO{FileName: "lb.o", Content: []byte("Z"), ExpectDigest: cur[:len(DigestPrefix)+12]}); err == nil || desiredstate.IsConflict(err) {
		t.Fatalf("short expect_digest: err = %v, want an argument error", err)
	}
}

func TestUploadLimits(t *testing.T) {
	store, err := NewStore(t.TempDir(), Options{MaxFileBytes: 4, MaxTotalBytes: 6})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handlers{Store: store}
	if _, err := upload(h, "big", "12345"); err == nil {
		t.Fatal("an upload over the per-file limit succeeded")
	}
	if _, err := upload(h, "a", "1234"); err != nil {
		t.Fatal(err)
	}
	if _, err := upload(h, "b", "1234"); err != nil { // same content: stored once
		t.Fatal(err)
	}
	if _, err := upload(h, "c", "567"); err == nil {
		t.Fatal("an upload over the total limit succeeded")
	}
	if names := store.Names(); len(names) != 2 {
		t.Fatalf("names = %v", names)
	}
	// Replacing a file drops its own previous versions rather than refusing:
	// b: 1234 -> 56 (total 4+2 = 6, history [1234]) -> 78. Keeping [56 1234] would
	// hold 8 bytes, dropping 1234 still 8 (a holds it), dropping 56 too gives 6.
	if _, err := upload(h, "b", "56"); err != nil {
		t.Fatal(err)
	}
	if _, err := upload(h, "b", "78"); err != nil {
		t.Fatalf("replace at the limit: %v", err)
	}
	if e, _ := store.Stat("b"); len(e.History) != 0 || e.Current.Digest != Digest([]byte("78")) {
		t.Fatalf("b = %+v, want 78 with no history", e)
	}
}

func TestUploadRefusesANameWithoutAFile(t *testing.T) {
	h := newTestHandlers(t, nil)
	// ...and the names of the store's own temp files in the flat directory.
	for _, n := range []string{"", ".", "..", "/", "a/..", flatTempPrefix + "x"} {
		if _, err := upload(h, n, "x"); err == nil {
			t.Errorf("upload %q succeeded", n)
		}
	}
	// A path is reduced to its last element, as before.
	if resp, err := upload(h, "dir/x.o", "x"); err != nil || resp.FileName != "x.o" {
		t.Fatalf("upload dir/x.o = %+v, %v", resp, err)
	}
}
