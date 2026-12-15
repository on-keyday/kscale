package desiredstate

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
)

// What a control plane does not know in the desired-state file is written back as it
// was read. A resource is three JSON values here, all compact:
//
//   - l:  the resource as the file held it at Load (written by any version),
//   - s0: this binary's snapshot of it just after Restore,
//   - s:  this binary's snapshot of it now.
//
// s0 is what this binary understood of l, so a member of an object in l with no
// counterpart in s0 is a field this binary does not know. s0 → s is what this binary
// changed since Load. merge applies that change to l rather than writing s alone, so
// the unknown members ride along.

// jsonKind is '{', '[' or 'v' (any other value) for a compact JSON value.
func jsonKind(raw json.RawMessage) byte {
	if len(raw) > 0 && (raw[0] == '{' || raw[0] == '[') {
		return raw[0]
	}
	return 'v'
}

// merge returns what to persist for a value, given l, s0 and s as above, and whether it
// differs from s (some unknown member of l was put back). path names the value in logs.
//
//   - objects: every member of s is kept (merged with l's when both l and s0 have it);
//     a member only l has is an unknown field and is kept; a member l and s0 have but s
//     does not was removed by this binary and stays removed. A removed object (an entry
//     deleted) takes its unknown fields with it.
//   - arrays: an array this binary did not change, with as many elements as l's, is
//     merged element by element. An array this binary changed is written as s: its
//     elements cannot be matched to l's, and the unknown members in them are lost
//     (reported through lost).
//   - anything else, or a change of kind: s.
func merge(l, s0, s json.RawMessage, path string, lost *[]string) (json.RawMessage, bool, error) {
	kl, k0, ks := jsonKind(l), jsonKind(s0), jsonKind(s)
	switch {
	case kl == '{' && k0 == '{' && ks == '{':
		var lm, bm, sm map[string]json.RawMessage
		if err := unmarshal3(l, s0, s, &lm, &bm, &sm); err != nil {
			return nil, false, err
		}
		res := make(map[string]json.RawMessage, len(sm)+len(lm))
		injected := false
		for k, sv := range sm {
			lv, inL := lm[k]
			bv, inB := bm[k]
			if !inL || !inB {
				res[k] = sv
				continue
			}
			mv, changed, err := merge(lv, bv, sv, path+"/"+k, lost)
			if err != nil {
				return nil, false, err
			}
			injected = injected || changed
			res[k] = mv
		}
		for k, lv := range lm {
			if _, inS := sm[k]; inS {
				continue
			}
			if _, inB := bm[k]; inB {
				continue // removed by this binary
			}
			res[k] = lv
			injected = true
		}
		if !injected {
			return s, false, nil
		}
		out, err := json.Marshal(res)
		return out, true, err
	case kl == '[' && k0 == '[' && ks == '[' && bytes.Equal(s0, s):
		var la, ba []json.RawMessage
		if err := json.Unmarshal(l, &la); err != nil {
			return nil, false, err
		}
		if err := json.Unmarshal(s0, &ba); err != nil {
			return nil, false, err
		}
		if len(la) != len(ba) {
			return s, false, nil
		}
		res := make([]json.RawMessage, len(ba))
		injected := false
		for i := range ba {
			mv, changed, err := merge(la[i], ba[i], ba[i], path+"/"+strconv.Itoa(i), lost)
			if err != nil {
				return nil, false, err
			}
			injected = injected || changed
			res[i] = mv
		}
		if !injected {
			return s, false, nil
		}
		out, err := json.Marshal(res)
		return out, true, err
	}
	if !bytes.Equal(s0, s) && hasUnknown(l, s0) {
		*lost = append(*lost, path)
	}
	return s, false, nil
}

// collectUnknown appends the paths of l's members that s0 has no counterpart for: the
// fields this binary does not know. Only names, never values (the file holds secrets).
func collectUnknown(l, s0 json.RawMessage, path string, out *[]string) {
	switch {
	case jsonKind(l) == '{' && jsonKind(s0) == '{':
		var lm, bm map[string]json.RawMessage
		if json.Unmarshal(l, &lm) != nil || json.Unmarshal(s0, &bm) != nil {
			return
		}
		for _, k := range slices.Sorted(maps.Keys(lm)) {
			bv, ok := bm[k]
			if !ok {
				*out = append(*out, path+"/"+k)
				continue
			}
			collectUnknown(lm[k], bv, path+"/"+k, out)
		}
	case jsonKind(l) == '[' && jsonKind(s0) == '[':
		var la, ba []json.RawMessage
		if json.Unmarshal(l, &la) != nil || json.Unmarshal(s0, &ba) != nil || len(la) != len(ba) {
			return
		}
		for i := range la {
			collectUnknown(la[i], ba[i], path+"/"+strconv.Itoa(i), out)
		}
	}
}

func hasUnknown(l, s0 json.RawMessage) bool {
	var paths []string
	collectUnknown(l, s0, "", &paths)
	return len(paths) > 0
}

func unmarshal3(a, b, c json.RawMessage, pa, pb, pc *map[string]json.RawMessage) error {
	if err := json.Unmarshal(a, pa); err != nil {
		return err
	}
	if err := json.Unmarshal(b, pb); err != nil {
		return err
	}
	return json.Unmarshal(c, pc)
}

// compact returns raw without insignificant whitespace, so equal values compare equal
// byte for byte.
func compact(raw json.RawMessage) (json.RawMessage, error) {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
