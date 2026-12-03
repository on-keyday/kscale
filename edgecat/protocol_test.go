package edgecat

import (
	"strings"
	"testing"
)

func TestProtocolOf(t *testing.T) {
	for _, c := range []struct{ head, want string }{
		{"SSH-2.0-x\r\n", "ssh"},
		{"OPTIONS rtsp://a RTSP/1.0\r\n", "rtsp"},
		{"OPTIONS / RTSP/1.0\r\n", "rtsp"},
		{"DESCRIBE x RTSP/1.0\r\n", "rtsp"},
		{"\x16\x03\x01\x02\x00", "tls"},
		{"\x03\x00\x00\x13\x0e", "rdp"},
		{"\x00\x00\x00\x2f\xffSMBr", "smb"},
		{"\x00\x00\x00\x2f\xfeSMB@", "smb"},
		{"EHLO x\r\n", "smtp"},
		{"HELO x\r\n", "smtp"},
		{"GET / HTTP/1.0\r\n", "http"},
		{"\x00\x01\x02", ""},
	} {
		if got := ProtocolOf([]byte(c.head)); got != c.want {
			t.Errorf("ProtocolOf(%q) = %q, want %q", c.head, got, c.want)
		}
	}
}

func TestHead(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"A\r\nB", "A\r\n"},
		{strings.Repeat("x", 20), strings.Repeat("x", 16)},
		{strings.Repeat("y", 69) + "\nrest", strings.Repeat("y", 64)},
		{strings.Repeat("z", 100), strings.Repeat("z", 16)}, // no newline at all
		{"", ""},
	} {
		if got := string(Head([]byte(c.in))); got != c.want {
			t.Errorf("Head(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
