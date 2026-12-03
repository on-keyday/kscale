package edgecat

import (
	"bytes"
	"regexp"
)

const (
	headNoNewline = 16 // bytes kept when the first line has no newline in reach
	headMax       = 64
)

// Head is what a raw target is keyed and matched by: the first line (through
// the newline) of what the client sent, cut at 64 bytes; with no newline at all
// (binary), its first 16 bytes.
func Head(b []byte) []byte {
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		return bytes.Clone(b[:min(i+1, headMax)])
	}
	return bytes.Clone(b[:min(len(b), headNoNewline)])
}

var (
	rtspLine = regexp.MustCompile(`^[A-Z_]+ \S+ RTSP/\d`)
	httpLine = regexp.MustCompile(`^[A-Z]+ \S+ HTTP/\d`)
	smtpCmd  = regexp.MustCompile(`^(?i:EHLO|HELO)\b`)
)

// ProtocolOf names the protocol a client's first bytes speak, from fixed
// signatures; "" when none fits (the edge pass's model may guess then).
func ProtocolOf(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte("SSH-")):
		return "ssh"
	case rtspLine.Match(head):
		return "rtsp"
	case httpLine.Match(head):
		return "http"
	case len(head) >= 3 && head[0] == 0x16 && head[1] == 0x03:
		return "tls"
	case len(head) >= 4 && head[0] == 0x03 && head[1] == 0x00:
		return "rdp" // TPKT
	case len(head) >= 8 && head[0] == 0x00 && (bytes.Equal(head[4:8], []byte("\xffSMB")) || bytes.Equal(head[4:8], []byte("\xfeSMB"))):
		return "smb"
	case smtpCmd.Match(head):
		return "smtp"
	}
	return ""
}
