package proto

import (
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/on-keyday/kscale/protobuf/wire"
)

// The generated decoders skip a field number they do not know, so a peer built
// before a field existed drops it without a trace. The helpers here let the two
// sides compare what a message uses with what a peer knows, from the generated
// code alone (no hand-kept list of fields): see workload_service.md.

// Appender is a generated message: it encodes itself.
type Appender interface {
	Append([]byte) ([]byte, error)
}

// KnownField is one field the generated Go type of a message has.
type KnownField[PT Appender] struct {
	Number uint64
	Name   string // the proto (JSON) name
	// Sample is a message with this field, and no other, set to a non-zero value.
	Sample PT
}

// KnownFields lists the fields of the generated message type T, sorted by
// number. It sets each exported struct field in turn to a non-zero value and
// reads back the one field number the encoder writes, so it reflects exactly
// what this binary's generated code encodes and decodes. Supported field types:
// scalars, strings, bytes, enums, repeated fields of these, and message
// pointers. Anything else (a oneof, a map, a proto3 optional scalar) is an
// error, and so is a field the encoder writes even when unset.
func KnownFields[T any, PT interface {
	*T
	Appender
}]() ([]KnownField[PT], error) {
	rt := reflect.TypeFor[T]()
	if rt.Kind() != reflect.Struct {
		return nil, fmt.Errorf("%s is not a struct", rt)
	}
	var out []KnownField[PT]
	seen := map[uint64]string{}
	for i := 0; i < rt.NumField(); i++ {
		sf := rt.Field(i)
		if !sf.IsExported() {
			continue
		}
		msg := PT(new(T))
		v, err := sampleValue(sf.Type)
		if err != nil {
			return nil, fmt.Errorf("%s.%s: %w", rt, sf.Name, err)
		}
		reflect.ValueOf(msg).Elem().Field(i).Set(v)
		b, err := msg.Append(nil)
		if err != nil {
			return nil, fmt.Errorf("%s.%s: encode: %w", rt, sf.Name, err)
		}
		nums, err := PresentFields(b)
		if err != nil {
			return nil, fmt.Errorf("%s.%s: %w", rt, sf.Name, err)
		}
		if len(nums) != 1 {
			return nil, fmt.Errorf("%s.%s: encodes as field numbers %v, want exactly one", rt, sf.Name, nums)
		}
		name, _, _ := strings.Cut(sf.Tag.Get("json"), ",")
		if name == "" {
			name = sf.Name
		}
		if prev, dup := seen[nums[0]]; dup {
			return nil, fmt.Errorf("%s: %s and %s both encode as field %d", rt, prev, name, nums[0])
		}
		seen[nums[0]] = name
		out = append(out, KnownField[PT]{Number: nums[0], Name: name, Sample: msg})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Number < out[j].Number })
	return out, nil
}

// PresentFields returns the distinct field numbers in an encoded message,
// sorted. The generated encoders write a field only when it is set (a non-zero
// scalar, a non-empty string / list, a non-nil message), so these are the
// fields the message uses.
func PresentFields(b []byte) ([]uint64, error) {
	set := map[uint64]bool{}
	var field wire.Field
	for len(b) > 0 {
		rest, err := field.Decode(b)
		if err != nil {
			return nil, fmt.Errorf("decode: %w", err)
		}
		set[field.Tag.Number()] = true
		b = rest
	}
	out := make([]uint64, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// sampleValue is a non-zero value of t (one element for a list, an empty
// message for a message pointer).
func sampleValue(t reflect.Type) (reflect.Value, error) {
	v := reflect.New(t).Elem()
	switch t.Kind() {
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1)
	case reflect.Slice:
		elem, err := sampleValue(t.Elem())
		if err != nil {
			return v, err
		}
		v.Set(reflect.Append(v, elem))
	case reflect.Pointer:
		if t.Elem().Kind() != reflect.Struct {
			return v, fmt.Errorf("unsupported field type %s", t)
		}
		v.Set(reflect.New(t.Elem()))
	default:
		return v, fmt.Errorf("unsupported field type %s", t)
	}
	return v, nil
}
