package nodewatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/desiredstate"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/objtrsf/trsf/mock"
)

// fakeMemoryStore is an in-memory agent_memory that, like the CP's policy, refuses
// writes and deletes outside agent/ when agentOnly is set (the monitor role).
type fakeMemoryStore struct {
	mu        sync.Mutex
	entries   map[string]MemoryEntry
	agentOnly bool
	rev       uint64 // like the CP store: every write stamps the next revision
	// beforePut, if set, runs (unlocked) at the start of every Put — a test's way
	// to slip another writer's change in between a tool's lookup and its Put.
	beforePut func()
}

func newFakeMemory(es ...MemoryEntry) *fakeMemoryStore {
	s := &fakeMemoryStore{entries: map[string]MemoryEntry{}, agentOnly: true}
	for _, e := range es {
		s.rev++
		e.Revision = s.rev
		s.entries[e.Name] = e
	}
	return s
}

func (s *fakeMemoryStore) List(ctx context.Context) ([]MemoryEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []MemoryEntry
	for _, e := range s.entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *fakeMemoryStore) Put(ctx context.Context, e MemoryEntry, cond PutCondition) error {
	if f := s.beforePut; f != nil {
		f()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.agentOnly && !strings.HasPrefix(e.Name, "agent/") {
		return errors.New("permission denied")
	}
	cur, exists := s.entries[e.Name]
	if err := desiredstate.CheckPrecondition("agent_memory", e.Name, exists, cur.Revision, cond.Revision, cond.Absent); err != nil {
		return err
	}
	s.rev++
	e.Revision = s.rev
	s.entries[e.Name] = e
	return nil
}

// write is another writer's unconditional put (e.g. the edge agent's remember).
func (s *fakeMemoryStore) write(e MemoryEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rev++
	e.Revision = s.rev
	s.entries[e.Name] = e
}

func (s *fakeMemoryStore) Delete(ctx context.Context, name string, revision uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.agentOnly && !strings.HasPrefix(name, "agent/") {
		return errors.New("permission denied")
	}
	cur, ok := s.entries[name]
	if !ok {
		return fmt.Errorf("%q not found", name)
	}
	if err := desiredstate.CheckPrecondition("agent_memory", name, ok, cur.Revision, revision, false); err != nil {
		return err
	}
	delete(s.entries, name)
	return nil
}

func (s *fakeMemoryStore) get(name string) (MemoryEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[name]
	return e, ok
}

var memNow = time.Date(2026, 12, 2, 23, 0, 0, 0, time.UTC)

func newTestMemory(store MemoryStore) *Memory {
	m := NewMemory(store, "nodewatch")
	m.Now = func() time.Time { return memNow }
	return m
}

func execTool(t *testing.T, tools []Tool, name string, args map[string]string) (string, error) {
	t.Helper()
	return execToolCtx(t, context.Background(), tools, name, args)
}

func execToolCtx(t *testing.T, ctx context.Context, tools []Tool, name string, args map[string]string) (string, error) {
	t.Helper()
	raw, _ := json.Marshal(args)
	for _, tl := range tools {
		if tl.Name() == name {
			return tl.Exec(ctx, raw)
		}
	}
	t.Fatalf("no tool %q", name)
	return "", nil
}

// The prompt block carries the operator's notes first, then the agents' findings,
// newest-verified first, labelled so the model can tell the operator's word from an
// earlier (possibly wrong) finding; it stays within its byte budget.
func TestMemoryPromptBlock(t *testing.T) {
	store := newFakeMemory(
		MemoryEntry{Name: "agent/old", Text: "old finding", Writer: "edge", VerifiedAt: "2026-11-01T00:00:00Z"},
		MemoryEntry{Name: "op/dns", Text: "SyncObjects errors on s3.dns are harmless"},
		MemoryEntry{Name: "agent/new", Text: "new finding", Writer: "nodewatch", VerifiedAt: "2026-12-02T00:00:00Z"},
	)
	m := newTestMemory(store)
	block := m.PromptBlock(context.Background())
	iOp, iNew, iOld := strings.Index(block, "op/dns"), strings.Index(block, "agent/new"), strings.Index(block, "agent/old")
	if iOp < 0 || iNew < 0 || iOld < 0 || !(iOp < iNew && iNew < iOld) {
		t.Fatalf("order op, newest agent, older agent not kept:\n%s", block)
	}
	if !strings.Contains(block, "SyncObjects errors on s3.dns are harmless") || !strings.Contains(block, "operator") {
		t.Fatalf("operator note not labelled:\n%s", block)
	}

	// Without room for every text, the oldest finding is left with its name.
	long := MemoryEntry{Name: "agent/old", Text: strings.Repeat("old finding ", 30), Writer: "edge", VerifiedAt: "2026-11-01T00:00:00Z"}
	store.write(long)
	m.PromptBytes = len(block) + 100
	short := m.PromptBlock(context.Background())
	if len(short) > m.PromptBytes {
		t.Fatalf("block %d bytes over budget %d", len(short), m.PromptBytes)
	}
	if !strings.Contains(short, "op/dns") || !strings.Contains(short, "new finding") || strings.Contains(short, "old finding") ||
		!strings.Contains(short, "by name only (1; recall gives the text): agent/old\n") {
		t.Fatalf("budget should leave the oldest agent finding its name only:\n%s", short)
	}
}

// remember writes agent/<name> stamped with the writer and time; it cannot touch
// op/, and an over-long note is a retryable refusal. forget removes agent/ only.
// Both record what changed for the pass's notice.
func TestRememberAndForget(t *testing.T) {
	store := newFakeMemory(MemoryEntry{Name: "op/keep", Text: "operator note"})
	m := newTestMemory(store)
	tools := m.Tools()

	if _, err := execTool(t, tools, "remember", map[string]string{"name": "s2-renewal", "text": "renewal WARNs are fixed"}); err != nil {
		t.Fatal(err)
	}
	e, ok := store.get("agent/s2-renewal")
	if !ok || e.Writer != "nodewatch" || e.VerifiedAt != memNow.Format(time.RFC3339) || e.Text != "renewal WARNs are fixed" {
		t.Fatalf("stored %+v, %v", e, ok)
	}
	if _, err := execTool(t, tools, "remember", map[string]string{"name": "agent/dup", "text": "x"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.get("agent/dup"); !ok {
		t.Fatal("an agent/ prefix given by the model is not doubled")
	}
	if _, err := execTool(t, tools, "remember", map[string]string{"name": "op/keep", "text": "overwritten"}); err == nil {
		t.Fatal("remember wrote an op/ entry")
	}
	_, err := execTool(t, tools, "remember", map[string]string{"name": "long", "text": strings.Repeat("x", m.MaxText+1)})
	var re *RetryableError
	if !errors.As(err, &re) {
		t.Fatalf("over-long note: %v, want a RetryableError", err)
	}
	if _, err := execTool(t, tools, "forget", map[string]string{"name": "op/keep"}); err == nil {
		t.Fatal("forget removed an op/ entry")
	}
	if _, err := execTool(t, tools, "forget", map[string]string{"name": "dup"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.get("op/keep"); !ok {
		t.Fatal("op/ entry lost")
	}

	changes := m.TakeChanges()
	if len(changes) != 3 || !strings.Contains(changes[0], "agent/s2-renewal") || !strings.Contains(changes[2], "forgot agent/dup") {
		t.Fatalf("changes %q", changes)
	}
	if len(m.TakeChanges()) != 0 {
		t.Fatal("TakeChanges did not drain")
	}
}

// capModel records the system prompt of every chat call, then plays turns.
type capModel struct {
	mockModel
	systems []string
}

func (c *capModel) chat(ctx context.Context, msgs []chatMessage, tools []toolSpec, onDelta deltaFunc) (chatMessage, error) {
	if len(msgs) > 0 && msgs[0].Role == "system" {
		c.systems = append(c.systems, msgs[0].Content)
	}
	return c.mockModel.chat(ctx, msgs, tools, onDelta)
}

func toolTurn(name string, args map[string]string) chatMessage {
	raw, _ := json.Marshal(args)
	return chatMessage{Role: "assistant", ToolCalls: []toolCall{{Function: toolCallFunc{Name: name, Arguments: raw}}}}
}

// A pass shows the model the memory, and what it remembers reaches the operator
// as one notice.
func TestMonitorPassUsesAndReportsMemory(t *testing.T) {
	store := newFakeMemory(MemoryEntry{Name: "op/dns", Text: "SyncObjects errors on s3.dns are harmless"})
	mem := newTestMemory(store)
	model := &capModel{mockModel: mockModel{turns: []chatMessage{
		toolTurn("remember", map[string]string{"name": "s2-renewal", "text": "cert renewal WARNs were fixed in 6979bb8"}),
		{Role: "assistant", Content: "done"},
	}}}
	reg := NewRegistry()
	reg.AddAll(mem.Tools())
	agent := NewAgent(model, reg, 5, testLogger())
	agent.Preamble = mem.PromptBlock
	sink := &recordSink{}
	m := &Monitor{Agent: agent, Rules: fakeCaller(nil, nil), Alerter: NewAlerter(), Sink: sink, Logger: testLogger(),
		Now: func() time.Time { return t0 }, Memory: mem}

	if err := m.RunPass(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(model.systems) == 0 || !strings.Contains(model.systems[0], "SyncObjects errors on s3.dns are harmless") {
		t.Fatalf("memory not in the system prompt: %q", model.systems)
	}
	if len(sink.got) != 1 || !strings.Contains(sink.got[0].Title, "memory") || !strings.Contains(sink.got[0].Text, "agent/s2-renewal") {
		t.Fatalf("want one memory notice, got %+v", sink.got)
	}
}

// The consolidation run tidies agent/ findings with its own prompt and reports
// what it changed; the operator's notes survive it whatever the model tries.
func TestConsolidateKeepsOperatorNotes(t *testing.T) {
	store := newFakeMemory(
		MemoryEntry{Name: "op/dns", Text: "SyncObjects errors on s3.dns are harmless"},
		MemoryEntry{Name: "agent/a", Text: "s2 renewal noise", Writer: "nodewatch"},
		MemoryEntry{Name: "agent/b", Text: "s2 renewal noise again", Writer: "edge"},
	)
	mem := newTestMemory(store)
	model := &capModel{mockModel: mockModel{turns: []chatMessage{
		toolTurn("forget", map[string]string{"name": "op/dns"}),
		toolTurn("forget", map[string]string{"name": "b"}),
		toolTurn("remember", map[string]string{"name": "stale/op/dns", "text": "op/dns may be outdated: s3.dns was redeployed"}),
		{Role: "assistant", Content: "done"},
	}}}
	reg := NewRegistry()
	reg.AddAll(mem.Tools())
	consolidator := NewAgent(model, reg, 6, testLogger())
	sink := &recordSink{}
	m := &Monitor{Alerter: NewAlerter(), Sink: sink, Logger: testLogger(), Memory: mem, Consolidator: consolidator}

	if err := m.Consolidate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.get("op/dns"); !ok {
		t.Fatal("consolidation removed an operator note")
	}
	if _, ok := store.get("agent/b"); ok {
		t.Fatal("duplicate agent finding not removed")
	}
	if len(model.systems) == 0 || model.systems[0] == systemPrompt || !strings.Contains(model.systems[0], "consolidat") {
		t.Fatalf("consolidation did not run with its own prompt: %q", model.systems)
	}
	if len(sink.got) != 1 || !strings.Contains(sink.got[0].Text, "forgot agent/b (was: s2 renewal noise again)") || !strings.Contains(sink.got[0].Text, "agent/stale/op/dns") {
		t.Fatalf("want one consolidation notice, got %+v", sink.got)
	}
}

// The notice tells a new note from a replaced one (with what it replaced), and a
// note remembered again unchanged only refreshes verified_at, without a notice line.
func TestRememberReportsUpdates(t *testing.T) {
	store := newFakeMemory(MemoryEntry{Name: "agent/base", Text: "old baseline", Writer: "nodewatch", VerifiedAt: "2026-12-01T00:00:00Z"})
	m := newTestMemory(store)
	tools := m.Tools()

	for _, a := range []map[string]string{
		{"name": "fresh", "text": "a new finding"},
		{"name": "base", "text": "new baseline"},
		{"name": "fresh", "text": "a new finding"},
	} {
		if _, err := execTool(t, tools, "remember", a); err != nil {
			t.Fatal(err)
		}
	}
	changes := m.TakeChanges()
	if len(changes) != 2 {
		t.Fatalf("want 2 change lines (the unchanged re-remember adds none), got %q", changes)
	}
	if !strings.HasPrefix(changes[0], "remembered agent/fresh") {
		t.Errorf("new note: %q", changes[0])
	}
	if !strings.HasPrefix(changes[1], "updated agent/base: new baseline") || !strings.Contains(changes[1], "was: old baseline") {
		t.Errorf("replaced note: %q", changes[1])
	}
	if e, _ := store.get("agent/fresh"); e.VerifiedAt != memNow.Format(time.RFC3339) {
		t.Errorf("re-remember did not refresh verified_at: %+v", e)
	}
}

// The replaced text is shown whole, so the operator can compare old and new.
func TestRememberShowsWholePreviousText(t *testing.T) {
	old := strings.Repeat("previous baseline detail; ", 15) // ~390 bytes
	store := newFakeMemory(MemoryEntry{Name: "agent/base", Text: old, Writer: "nodewatch"})
	m := newTestMemory(store)
	if _, err := execTool(t, m.Tools(), "remember", map[string]string{"name": "base", "text": "new baseline"}); err != nil {
		t.Fatal(err)
	}
	changes := m.TakeChanges()
	if len(changes) != 1 || !strings.Contains(changes[0], "(was: "+old+")") {
		t.Fatalf("previous text not shown whole: %q", changes)
	}
}

// verify marks a note checked now without touching its text and without a notice
// line, and keeps what the check rested on. The evidence must name a tool this
// run actually called; op/ and unknown notes are refused.
func TestVerifyRefreshesWithoutNotice(t *testing.T) {
	store := newFakeMemory(
		MemoryEntry{Name: "agent/base", Text: "baseline", Writer: "edge", VerifiedAt: "2026-11-01T00:00:00Z"},
		MemoryEntry{Name: "op/keep", Text: "operator note"},
	)
	m := newTestMemory(store)
	tools := m.Tools()
	ctx := withCallLog(context.Background())
	recordCall(ctx, "node_list")
	recordGiven(ctx, m.PromptBlock(ctx))

	ev := "node_list: all 11 nodes Running"
	if _, err := execToolCtx(t, ctx, tools, "verify", map[string]string{"name": "base", "evidence": ev}); err != nil {
		t.Fatal(err)
	}
	e, _ := store.get("agent/base")
	if e.Text != "baseline" || e.Writer != "edge" || e.VerifiedAt != memNow.Format(time.RFC3339) || e.VerifiedBy != ev {
		t.Fatalf("after verify: %+v", e)
	}
	if c := m.TakeChanges(); len(c) != 0 {
		t.Fatalf("verify produced notice lines %q", c)
	}
	if _, err := execToolCtx(t, ctx, tools, "verify", map[string]string{"name": "op/keep", "evidence": ev}); err == nil {
		t.Error("verify touched an op/ note")
	}
	if _, err := execToolCtx(t, ctx, tools, "verify", map[string]string{"name": "nope", "evidence": ev}); err == nil {
		t.Error("verify of an unknown note succeeded")
	}
}

// A check that rests on nothing is refused: no evidence, evidence that names no
// tool, or a tool this run never called (a claim read off the note itself).
func TestVerifyNeedsEvidenceFromThisRun(t *testing.T) {
	store := newFakeMemory(MemoryEntry{Name: "agent/base", Text: "baseline", VerifiedAt: "2026-11-01T00:00:00Z"})
	m := newTestMemory(store)
	tools := m.Tools()
	ctx := withCallLog(context.Background())
	recordCall(ctx, "node_list")

	for _, ev := range []string{"", "looks right", "vip_list: VIP on 3 nodes", "verify: fine", "remember: x"} {
		_, err := execToolCtx(t, ctx, tools, "verify", map[string]string{"name": "base", "evidence": ev})
		var re *RetryableError
		if !errors.As(err, &re) {
			t.Errorf("evidence %q: %v, want a RetryableError", ev, err)
		}
	}
	if e, _ := store.get("agent/base"); e.VerifiedAt != "2026-11-01T00:00:00Z" {
		t.Fatalf("a refused verify moved verified_at: %+v", e)
	}
}

// remember marks what it writes as "written" (the writer's own observation).
func TestRememberMarksWritten(t *testing.T) {
	store := newFakeMemory()
	m := newTestMemory(store)
	if _, err := execTool(t, m.Tools(), "remember", map[string]string{"name": "x", "text": "y"}); err != nil {
		t.Fatal(err)
	}
	if e, _ := store.get("agent/x"); e.VerifiedBy != "written" {
		t.Fatalf("%+v", e)
	}
}

// The prompt shows what a note's last check rested on.
func TestPromptShowsEvidence(t *testing.T) {
	store := newFakeMemory(MemoryEntry{Name: "agent/base", Text: "baseline", Writer: "nodewatch",
		VerifiedAt: "2026-12-03T00:00:00Z", VerifiedBy: "node_list: 11 Running"})
	if b := newTestMemory(store).PromptBlock(context.Background()); !strings.Contains(b, "node_list: 11 Running") {
		t.Fatalf("evidence missing:\n%s", b)
	}
}

// Through a real run: a verify before any read tool is refused, the same verify
// after the model called node_list goes through with its evidence.
func TestVerifyThroughAgentRun(t *testing.T) {
	store := newFakeMemory(MemoryEntry{Name: "agent/base", Text: "baseline", VerifiedAt: "2026-11-01T00:00:00Z"})
	mem := newTestMemory(store)
	reg := NewRegistry()
	reg.AddAll(mem.Tools())
	reg.Add(&recordTool{name: "node_list"})
	ev := map[string]string{"name": "base", "evidence": "node_list: 11 Running"}
	model := &capModel{mockModel: mockModel{turns: []chatMessage{
		toolTurn("verify", ev),
		toolTurn("node_list", map[string]string{}),
		toolTurn("verify", ev),
		{Role: "assistant", Content: "done"},
	}}}
	agent := NewAgent(model, reg, 8, testLogger())
	agent.Preamble = mem.PromptBlock
	if err := agent.RunWith(context.Background(), "sys", "user"); err != nil {
		t.Fatal(err)
	}
	e, _ := store.get("agent/base")
	if e.VerifiedBy != "node_list: 11 Running" || e.VerifiedAt != memNow.Format(time.RFC3339) {
		t.Fatalf("after the run: %+v", e)
	}
}

// verify is a read-modify-write of the stamp: when another writer rewrites the note
// between verify's lookup and its Put, the conditional Put conflicts, verify re-reads,
// sees the text changed under it, and refuses — the other writer's text survives,
// and is not stamped with evidence that was about the old text.
func TestVerifyDoesNotOverwriteConcurrentRemember(t *testing.T) {
	store := newFakeMemory(MemoryEntry{Name: "agent/base", Text: "old text", Writer: "nodewatch", VerifiedAt: "2026-11-01T00:00:00Z"})
	m := newTestMemory(store)
	ctx := withCallLog(context.Background())
	recordCall(ctx, "node_list")
	recordGiven(ctx, m.PromptBlock(ctx))

	once := false
	store.beforePut = func() {
		if !once {
			once = true
			store.write(MemoryEntry{Name: "agent/base", Text: "corrected text", Writer: "edge", VerifiedAt: "2026-12-02T22:00:00Z", VerifiedBy: "written"})
		}
	}
	_, err := execToolCtx(t, ctx, m.Tools(), "verify", map[string]string{"name": "base", "evidence": "node_list: all Running"})
	var re *RetryableError
	if !errors.As(err, &re) || !strings.Contains(err.Error(), "rewritten") {
		t.Fatalf("verify over a concurrent rewrite: %v, want the (retryable) rewritten refusal", err)
	}
	if e, _ := store.get("agent/base"); e.Text != "corrected text" || e.Writer != "edge" || e.VerifiedBy != "written" {
		t.Fatalf("the concurrent remember was lost: %+v", e)
	}
}

// Two verifies racing: the loser's Put conflicts, it re-reads, finds the same text
// (only the stamp moved) and stamps again — one retry, no error.
func TestVerifyRetriesOnceOnStampOnlyConflict(t *testing.T) {
	store := newFakeMemory(MemoryEntry{Name: "agent/base", Text: "baseline", Writer: "edge", VerifiedAt: "2026-11-01T00:00:00Z"})
	m := newTestMemory(store)
	ctx := withCallLog(context.Background())
	recordCall(ctx, "node_list")
	recordGiven(ctx, m.PromptBlock(ctx))

	puts := 0
	store.beforePut = func() {
		puts++
		if puts == 1 {
			store.write(MemoryEntry{Name: "agent/base", Text: "baseline", Writer: "edge", VerifiedAt: "2026-12-02T22:00:00Z", VerifiedBy: "vip_list: ok"})
		}
	}
	ev := "node_list: all Running"
	if _, err := execToolCtx(t, ctx, m.Tools(), "verify", map[string]string{"name": "base", "evidence": ev}); err != nil {
		t.Fatal(err)
	}
	if e, _ := store.get("agent/base"); e.Text != "baseline" || e.VerifiedBy != ev || e.VerifiedAt != memNow.Format(time.RFC3339) {
		t.Fatalf("after the retried verify: %+v", e)
	}
	if puts != 2 {
		t.Fatalf("%d Puts, want 2 (one conflict, one retry)", puts)
	}

	// A store that conflicts on every Put: verify gives up after one retry and
	// returns the conflict to the model as a tool error.
	puts = 0
	store.beforePut = func() {
		puts++
		e, _ := store.get("agent/base")
		store.write(e)
	}
	_, err := execToolCtx(t, ctx, m.Tools(), "verify", map[string]string{"name": "base", "evidence": ev})
	var re *RetryableError
	if !errors.As(err, &re) || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("verify under constant conflicts: %v, want the conflict as a RetryableError", err)
	}
	if puts != 2 {
		t.Fatalf("%d Puts under constant conflicts, want 2 (one retry)", puts)
	}
}

// remember writes conditionally on what it read: a note created by another writer
// after remember's lookup is not silently replaced as if it were new — remember
// re-reads and reports what it actually replaced.
func TestRememberReportsWhatItReplacedUnderRace(t *testing.T) {
	store := newFakeMemory()
	m := newTestMemory(store)
	once := false
	store.beforePut = func() {
		if !once {
			once = true
			store.write(MemoryEntry{Name: "agent/x", Text: "edge's note", Writer: "edge"})
		}
	}
	out, err := execTool(t, m.Tools(), "remember", map[string]string{"name": "x", "text": "nodewatch's note"})
	if err != nil {
		t.Fatal(err)
	}
	if out != "updated agent/x" {
		t.Fatalf("remember over a concurrent create said %q, want it to report the update", out)
	}
	if c := m.TakeChanges(); len(c) != 1 || !strings.Contains(c[0], "(was: edge's note)") {
		t.Fatalf("notice %q does not show the replaced text", c)
	}
}

// The evidence of a verify is about the text the model read. A note rewritten during the
// run, before the verify, is not stamped with evidence about its old text; the refusal
// gives the new text, and with that read the note can be verified. The same for a note
// the run was given by name only, or whose text only begins like one it read.
func TestVerifyIsAboutTheTextTheModelRead(t *testing.T) {
	store := newFakeMemory(MemoryEntry{Name: "agent/base", Text: "all nodes run A, and B", Writer: "nodewatch", VerifiedAt: "2026-11-01T00:00:00Z"})
	mem := newTestMemory(store)
	reg := NewRegistry()
	reg.AddAll(mem.Tools())
	reg.Add(&recordTool{name: "node_list"})
	agent := NewAgent(nil, reg, 8, testLogger())
	ctx := withCallLog(context.Background())
	recordGiven(ctx, mem.PromptBlock(ctx))
	// One message with three calls: what recall gives, the model has not read when it
	// writes the evidence beside it.
	verify := func() string {
		t.Helper()
		calls := toolTurn("node_list", nil).ToolCalls
		calls = append(calls, toolTurn("recall", map[string]string{"names": "agent/base"}).ToolCalls...)
		calls = append(calls, toolTurn("verify", map[string]string{"name": "base", "evidence": "node_list: 11 Running"}).ToolCalls...)
		msgs, _, _, err := agent.processTools(ctx, nil, calls, noEmit)
		if err != nil {
			t.Fatal(err)
		}
		recordRead(ctx, msgs)
		return msgs[2].Content
	}
	for _, text := range []string{"all nodes run B", "all nodes run A"} {
		store.write(MemoryEntry{Name: "agent/base", Text: text, Writer: "edge", VerifiedAt: "2026-12-02T22:00:00Z", VerifiedBy: "written"})
		if out := verify(); !strings.Contains(out, "not verified") || !strings.Contains(out, text) {
			t.Fatalf("verify of a text the run has not read: %q", out)
		}
		if e, _ := store.get("agent/base"); e.VerifiedBy != "written" {
			t.Fatalf("stamped all the same: %+v", e)
		}
		if out := verify(); !strings.Contains(out, "verified agent/base") {
			t.Fatalf("verify after the refusal showed the text: %q", out)
		}
	}
}

// A control plane from before revisions lists the notes without one. A write over such a
// note could not be made conditional, so it is refused, not made blindly.
func TestMemoryWritesNeedRevisions(t *testing.T) {
	store := newFakeMemory()
	store.entries["agent/base"] = MemoryEntry{Name: "agent/base", Text: "baseline"}
	m := newTestMemory(store)
	ctx := withCallLog(context.Background())
	recordCall(ctx, "node_list")
	recordGiven(ctx, m.PromptBlock(ctx))
	for tool, args := range map[string]map[string]string{
		"verify":   {"name": "base", "evidence": "node_list: ok"},
		"remember": {"name": "base", "text": "other"},
		"forget":   {"name": "base"},
	} {
		if _, err := execToolCtx(t, ctx, m.Tools(), tool, args); !errors.Is(err, desiredstate.ErrNoPreconditions) {
			t.Errorf("%s: %v, want ErrNoPreconditions", tool, err)
		}
	}
	if e, ok := store.get("agent/base"); !ok || e.Text != "baseline" || e.VerifiedAt != "" {
		t.Errorf("written all the same: %+v, %v", e, ok)
	}
}

// memoryCP records the RPCs of the agent_memory service that reach it.
type memoryCP struct {
	pb.UnimplementedAgentMemoryServiceServer
	calls []string
}

func (c *memoryCP) Apply(context.Context, *pbaccess.ResourceAgentMemoryActionApplyArgsDTO) (*pbaccess.ResourceAgentMemoryActionApplyResponseDTO, error) {
	c.calls = append(c.calls, "Apply")
	return &pbaccess.ResourceAgentMemoryActionApplyResponseDTO{}, nil
}

func (c *memoryCP) ApplyIf(context.Context, *pbaccess.ResourceAgentMemoryActionApplyArgsDTO) (*pbaccess.ResourceAgentMemoryActionApplyResponseDTO, error) {
	c.calls = append(c.calls, "ApplyIf")
	return &pbaccess.ResourceAgentMemoryActionApplyResponseDTO{}, nil
}

func (c *memoryCP) Delete(context.Context, *pbaccess.ResourceAgentMemoryActionDeleteArgsDTO) (*pbaccess.ResourceAgentMemoryActionDeleteResponseDTO, error) {
	c.calls = append(c.calls, "Delete")
	return &pbaccess.ResourceAgentMemoryActionDeleteResponseDTO{}, nil
}

func (c *memoryCP) DeleteIf(context.Context, *pbaccess.ResourceAgentMemoryActionDeleteArgsDTO) (*pbaccess.ResourceAgentMemoryActionDeleteResponseDTO, error) {
	c.calls = append(c.calls, "DeleteIf")
	return &pbaccess.ResourceAgentMemoryActionDeleteResponseDTO{}, nil
}

type withoutConditional struct{ *rpc.RPCManager }

func (o withoutConditional) RegisterMethod(service, method string, h rpc.MethodHandler) {
	if !strings.HasSuffix(method, "If") {
		o.RPCManager.RegisterMethod(service, method, h)
	}
}

// The store sends a conditional write by the RPC that only a control plane with write
// preconditions has: another one refuses it.
func TestKscaleMemoryStoreConditionalWrites(t *testing.T) {
	for _, older := range []bool{false, true} {
		logger := slog.New(slog.DiscardHandler)
		clientT, serverT := mock.SetupClientServerEx(t, slog.LevelWarn)
		mock.BackgroundIO(t, clientT, serverT)
		mgr, cp := rpc.NewRPCManager(), &memoryCP{}
		var reg rpc.Registry = mgr
		if older {
			reg = withoutConditional{mgr}
		}
		pb.RegisterAgentMemoryServiceServer(reg, cp)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		go func() {
			for {
				conn, err := serverT.AcceptBidirectionalStream(ctx)
				if err != nil {
					return
				}
				if magic, err := rpc.DecodeMagic(ctx, conn); err != nil || magic != rpc.StreamMagicRPCS {
					conn.CloseBoth()
					continue
				}
				mgr.HandleService(ctx, logger, conn)
			}
		}()
		s := &KscaleMemoryStore{}
		s.SetSource(rpc.NewTrsfStreamSource(clientT, logger))
		conditional := []error{
			s.Put(ctx, MemoryEntry{Name: "agent/a"}, PutCondition{Revision: 3}),
			s.Put(ctx, MemoryEntry{Name: "agent/a"}, PutCondition{Absent: true}),
			s.Delete(ctx, "agent/a", 3),
		}
		for i, err := range conditional {
			if older != errors.Is(err, desiredstate.ErrNoPreconditions) || (!older && err != nil) {
				t.Errorf("older=%v: conditional write %d: %v", older, i, err)
			}
		}
		if err := errors.Join(s.Put(ctx, MemoryEntry{Name: "agent/a"}, PutCondition{}), s.Delete(ctx, "agent/a", 0)); err != nil {
			t.Errorf("older=%v: unconditional writes: %v", older, err)
		}
		want := "ApplyIf ApplyIf DeleteIf Apply Delete"
		if older {
			want = "Apply Delete"
		}
		if got := strings.Join(cp.calls, " "); got != want {
			t.Errorf("older=%v: calls %q, want %q", older, got, want)
		}
	}
}
