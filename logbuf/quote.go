package logbuf

import (
	"strconv"
	"strings"
	"unicode"
)

// QuoteValue returns an attribute value for a "key=value" line, quoted when it could
// otherwise be read as more than one value: it is empty, or has a space, "=", a quote
// or an unprintable character. Values can be text a remote caller chose, which must
// not pass for another attribute or another line.
func QuoteValue(v string) string {
	if v == "" || strings.ContainsFunc(v, func(r rune) bool {
		return r == '=' || r == '"' || r == unicode.ReplacementChar || unicode.IsSpace(r) || !unicode.IsPrint(r)
	}) {
		return strconv.Quote(v)
	}
	return v
}
