package container

import (
	"reflect"
	"testing"
)

func TestLogLines(t *testing.T) {
	if got := logLines(nil); got != nil {
		t.Fatalf("empty log: %q", got)
	}
	in := "t stdout F plain\ttab\n" +
		"t stderr F \x1b[2Jcleared\n" +
		"t stdout F bad \xff utf8 and \u00e9\n" +
		"t stdout P no newline at the end"
	want := []string{
		"t stdout F plain\ttab",
		`t stderr F \x1b[2Jcleared`,
		`t stdout F bad \xff utf8 and ` + "\u00e9",
		"t stdout P no newline at the end",
	}
	if got := logLines([]byte(in)); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	// U+FFFD written by the container itself is text, not an invalid byte.
	if got := printable("a\ufffdb\r"); got != "a\ufffdb"+`\x0d` {
		t.Fatalf("got %q", got)
	}
}
