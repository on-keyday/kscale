package nodewatch

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// requestRefused is a chat error for a request the server would not take as it is (HTTP
// 400 or 413). What is over the context window gets this, in words that differ between
// servers; so does a malformed request.
type requestRefused struct{ error }

func (e requestRefused) Unwrap() error { return e.error }

// minLeftOut is the size from which a tool result is worth leaving out. Shorter ones stay:
// notify's says that the notice is already sent.
const minLeftOut = 512

// chatInWindow is one model call. The history only grows during a run, and how much of it
// an OpenAI-API server takes is not known here: the window is the server's setting, and
// bytes do not tell tokens. So the server tells that it is full, by refusing the request:
// older tool results are then left out, half of their bytes at a time, until it is taken
// or there is none left. An answer that was cut is asked for again too, but once, since it
// may be a limit on answers that cut it; an observer sees its fragments again, and then the
// whole text of the second. (Ollama does neither: it drops old messages by itself.)
// It returns the history as it was sent; msgs itself is not changed.
func (a *Agent) chatInWindow(ctx context.Context, msgs []chatMessage, specs []toolSpec, onDelta deltaFunc) ([]chatMessage, chatMessage, error) {
	askedAgain := false
	for {
		resp, err := a.model.chat(ctx, msgs, specs, onDelta)
		refused := errors.As(err, new(requestRefused))
		cut := err == nil && resp.cut && !askedAgain
		if !refused && !cut {
			return msgs, resp, err
		}
		shorter, results, bytes := leaveOutResults(msgs)
		if results == 0 {
			return msgs, resp, err
		}
		a.logger.Warn("nodewatch: asking the LLM server again without the older tool results",
			"left_out", results, "bytes", bytes, "answer_cut", cut, "error", err)
		msgs, askedAgain = shorter, askedAgain || cut
	}
}

// leaveOutResults returns msgs with the oldest tool results replaced by a line that says
// so, as many as make up half the bytes of those that can be. The newest result always
// stays, and so do the calls, so the model sees what it has asked for already.
func leaveOutResults(msgs []chatMessage) (out []chatMessage, results, bytes int) {
	var can []int
	total, newest := 0, true
	for i, m := range slices.Backward(msgs) {
		if m.Role != "tool" {
			continue
		}
		if !newest && len(m.Content) >= minLeftOut {
			can, total = append(can, i), total+len(m.Content)
		}
		newest = false
	}
	out = slices.Clone(msgs)
	for _, i := range slices.Backward(can) { // oldest first
		if 2*bytes >= total {
			break
		}
		stamp, result := cutStamp(out[i].Content)
		bytes += len(out[i].Content)
		results++
		out[i].Content = fmt.Sprintf("%s[%d bytes, left out to make room; call the tool again only if you must]", stamp, len(result))
	}
	return out, results, bytes
}
