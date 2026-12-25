package nodewatch

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

// readableStats is a stats get answer for the model: the packed counters of an l4lb
// (packet sizes, source addresses, ...), which JSON shows as long base64 text, are
// replaced by their size. The model cannot read them, and they stood before the rest of
// the node's stats, which the cut at maxToolResult then took away. What is not the JSON of
// a StatBatch is returned as it is.
func readableStats(out string) string {
	dec := json.NewDecoder(strings.NewReader(out))
	dec.UseNumber() // uint64 counters stay exact
	var v any
	if err := dec.Decode(&v); err != nil {
		return out
	}
	b, err := json.MarshalIndent(hideBytes(v, reflect.TypeFor[pbstat.StatBatch]()), "", "  ")
	if err != nil {
		return out
	}
	return string(b)
}

// hideBytes returns v, the decoded JSON of a t, with its []byte fields described.
func hideBytes(v any, t reflect.Type) any {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch v := v.(type) {
	case string:
		if t == reflect.TypeFor[[]byte]() {
			return fmt.Sprintf("(binary, %d base64 characters, not shown)", len(v))
		}
	case []any:
		if t.Kind() == reflect.Slice {
			for i := range v {
				v[i] = hideBytes(v[i], t.Elem())
			}
		}
	case map[string]any:
		if t.Kind() != reflect.Struct {
			break
		}
		for i := range t.NumField() {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			if field, ok := v[name]; ok {
				v[name] = hideBytes(field, t.Field(i).Type)
			}
		}
	}
	return v
}
