package nodewatch

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// windowServer is an OpenAI-compatible server that refuses a request whose messages are
// over window bytes with a 400. To one that fits it answers with the next batch of tool
// calls, and once they are used up with "done".
type windowServer struct {
	window   int
	batches  [][]string // the common_name of each call of a message
	accepted []oaRequest
	refused  int
	status   int // of a refusal; 0 = 400
	room     int // an answer to messages that leave less than this is cut
	cut      int
}

func (s *windowServer) start(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req oaRequest
		if err := json.Unmarshal(b, &req); err != nil {
			t.Error(err)
		}
		size := 0
		for _, m := range req.Messages {
			size += len(m.Content)
		}
		if size > s.window {
			s.refused++
			status := s.status
			if status == 0 {
				status = http.StatusBadRequest
			}
			http.Error(w, fmt.Sprintf(`{"error":{"message":"prompt (%d) leaves no room in the context (%d)"}}`, size, s.window), status)
			return
		}
		if size > s.window-s.room {
			s.cut++
			io.WriteString(w, `{"choices":[{"message":{"role":"assistant","reasoning_content":"I sh"},"finish_reason":"length"}]}`)
			return
		}
		s.accepted = append(s.accepted, req)
		msg := map[string]any{"role": "assistant", "content": "done"}
		if len(s.batches) > 0 {
			var calls []any
			for _, node := range s.batches[0] {
				args, _ := json.Marshal(map[string]string{"common_name": node})
				calls = append(calls, map[string]any{"id": "x", "type": "function",
					"function": map[string]any{"name": "stats_get", "arguments": string(args)}})
			}
			s.batches = s.batches[1:]
			msg = map[string]any{"role": "assistant", "content": "", "tool_calls": calls}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": msg}}})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// bigTool returns size bytes that begin with the common_name it was asked for.
type bigTool struct {
	recordTool
	size int
}

func (b *bigTool) Exec(_ context.Context, args json.RawMessage) (string, error) {
	var a struct {
		CommonName string `json:"common_name"`
	}
	_ = json.Unmarshal(args, &a)
	return a.CommonName + ":" + strings.Repeat("x", b.size), nil
}

func windowAgent(t *testing.T, s *windowServer, resultSize int) *Agent {
	t.Helper()
	reg := NewRegistry()
	reg.Add(&bigTool{recordTool: recordTool{name: "stats_get"}, size: resultSize})
	a, err := NewLLMAgent(Config{API: APIOpenAI, LLMHost: s.start(t), Model: "m", MaxSteps: 60}, reg, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func oneByOne(n int) (batches [][]string) {
	for i := range n {
		batches = append(batches, []string{fmt.Sprintf("node%d", i)})
	}
	return batches
}

// A pass whose tool results add up to several times the context still reaches its answer,
// and the model is always given its newest result.
func TestPassOutgrowsContext(t *testing.T) {
	const calls = 50
	s := &windowServer{window: 20000, batches: oneByOne(calls)}
	if err := windowAgent(t, s, 2000).Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(s.accepted) != calls+1 {
		t.Fatalf("%d requests answered, want %d", len(s.accepted), calls+1)
	}
	if s.refused == 0 || s.refused > calls/2 {
		t.Errorf("%d requests refused: one refusal is to make room for several results", s.refused)
	}
	for i, req := range s.accepted[1:] {
		last := req.Messages[len(req.Messages)-1]
		if !strings.Contains(last.Content, fmt.Sprintf("node%d:xxx", i)) {
			t.Fatalf("request %d: the newest result is %.80q", i+1, last.Content)
		}
	}
	// What is left out says so, keeps its time, and the call that asked for it stays.
	msgs := s.accepted[calls].Messages
	if c := msgs[2].ToolCalls; len(c) != 1 || !strings.Contains(c[0].Function.Arguments, "node0") {
		t.Errorf("the first call = %+v", c)
	}
	if c := msgs[3].Content; !strings.HasPrefix(c, "[gathered ") || !strings.Contains(c, "left out") || strings.Contains(c, "xxx") {
		t.Errorf("the first result = %.200q", c)
	}
	if msgs[0].Role != "system" || !strings.HasPrefix(msgs[1].Content, userPrompt) {
		t.Errorf("the prompts changed: %.80q, %.80q", msgs[0].Content, msgs[1].Content)
	}
}

// A request that just fits leaves the model no room to answer: the empty answer it gets out
// is not taken for the end of the pass.
func TestCutAnswerIsAskedForAgain(t *testing.T) {
	s := &windowServer{window: 20000, room: 3000, batches: oneByOne(20)}
	if err := windowAgent(t, s, 2000).Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if s.cut == 0 || len(s.accepted) != 21 {
		t.Fatalf("%d answers cut, %d requests answered, want some and 21", s.cut, len(s.accepted))
	}

	// Cut whatever is left out: asked again once, and then taken as it is.
	s = &windowServer{window: 1 << 20, batches: oneByOne(8)}
	a := windowAgent(t, s, 2000)
	msgs := []chatMessage{{Role: "user", Content: "hi"}}
	for range 5 {
		msgs = append(msgs, chatMessage{Role: "tool", Content: stampToolResult(strings.Repeat("x", 2000))})
	}
	s.room = s.window
	if _, resp, err := a.chatInWindow(context.Background(), msgs, nil, nil); err != nil || resp.Thinking != "I sh" || s.cut != 2 {
		t.Fatalf("%d requests, answer %+v, error %v", s.cut, resp, err)
	}
}

// Of the results of one message, those left out before the model saw them are not what it
// has read: verify goes by that.
func TestLeftOutIsNotRead(t *testing.T) {
	s := &windowServer{window: 9000, batches: [][]string{{"node0", "node1", "node2", "node3", "node4", "node5"}}}
	a := windowAgent(t, s, 2000)
	ctx := withCallLog(context.Background())
	if _, _, _, err := a.runTurn(ctx, []chatMessage{{Role: "user", Content: "hi"}}, nil); err != nil {
		t.Fatal(err)
	}
	if modelWasGiven(ctx, "node0:xxx") || !modelWasGiven(ctx, "node5:xxx") {
		t.Error("want node5's result recorded as read, and node0's not")
	}
}

// The results of one message can be too much together, before the model has read any.
func TestOneMessageOutgrowsContext(t *testing.T) {
	s := &windowServer{window: 9000, status: http.StatusRequestEntityTooLarge,
		batches: [][]string{{"node0", "node1", "node2", "node3", "node4", "node5"}}}
	if err := windowAgent(t, s, 2000).Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	msgs := s.accepted[1].Messages
	if !strings.Contains(msgs[3].Content, "left out") || !strings.Contains(msgs[8].Content, "node5:xxx") {
		t.Errorf("first result %.80q, last %.80q", msgs[3].Content, msgs[8].Content)
	}
}

// A request that is refused whatever is left out ends the run with the server's words.
func TestRefusedForGood(t *testing.T) {
	s := &windowServer{window: 10}
	err := windowAgent(t, s, 2000).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "leaves no room") {
		t.Fatalf("err = %v", err)
	}
	if s.refused != 1 {
		t.Errorf("%d requests, want 1: there was nothing to leave out", s.refused)
	}
}

// A chat session holds the results of its earlier turns. A turn that fails leaves them
// as they were; one that succeeds keeps the room it made.
func TestChatOutgrowsContext(t *testing.T) {
	s := &windowServer{window: 1 << 20, batches: oneByOne(4)}
	chat := NewChatServer(windowAgent(t, s, 2000))
	send := func() string {
		t.Helper()
		sink := &lastEvent{}
		if err := chat.SendTo(context.Background(), &pbaccess.ResourceMonitorChatActionSendArgsDTO{SessionId: "s", Message: "hi"}, sink); err != nil {
			t.Fatal(err)
		}
		return sink.kind
	}
	bytes := func() (n int) {
		for _, m := range chat.session("s").msgs[1:] {
			n += len(m.Content)
		}
		return n
	}
	if k := send(); k != "assistant" {
		t.Fatalf("first turn ended with %q", k)
	}
	full := bytes()
	s.window = 10
	if k := send(); k != "error" || bytes() != full {
		t.Fatalf("a refused turn ended with %q and left %d of %d bytes", k, bytes(), full)
	}
	if s.refused != 3 { // whole, without 2 of the 3 older results, without the third
		t.Errorf("%d requests refused, want 3", s.refused)
	}
	s.window = len(chat.session("s").msgs[0].Content) + full - 1000
	if k := send(); k != "assistant" || bytes() >= full {
		t.Fatalf("the turn ended with %q and left %d of %d bytes", k, bytes(), full)
	}
}

type lastEvent struct{ kind string }

func (l *lastEvent) Send(e *pb.ChatEvent) error { l.kind = e.Kind; return nil }
