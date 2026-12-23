package client

import (
	"strings"
	"testing"
)

// validateArgValue must accept exactly what the generated dispatch's binders
// accept — for []string that is parseStringList (comma-separated OR JSON array),
// not JSON-only: the TUI validates on submit with this and its form hint
// advertises the comma form.
func TestValidateArgValueStringList(t *testing.T) {
	arg := ArgSpec{Name: "ports", Type: "[]string"}
	cases := []struct {
		name    string
		in      string
		wantErr bool
	}{
		{"comma-separated", "tcp:443,udp:443,icmp:echo", false},
		{"single element", "tcp:443", false},
		{"json array", `["tcp:443","udp:443"]`, false},
		{"malformed json errors, no fallback", `["a",`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateArgValue(arg, tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateArgValue(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			}
		})
	}
}

// A uint32 arg is bound by the generated dispatch with strconv.ParseUint(v, 10, 32), so
// the form's pre-apply check must parse it the same way. Checking it with ParseInt(v, 10, 64)
// accepted "-1" and 4294967296, which only the apply then refused.
func TestValidateArgValueUint32Range(t *testing.T) {
	arg := ArgSpec{Name: "cpu_reserved_millicores", Type: "uint32"}
	cases := []struct {
		name    string
		in      string
		wantErr bool
	}{
		{"negative", "-1", true},
		{"just past 2^32", "4294967296", true},
		{"far past 2^32", "99999999999", true},
		{"zero", "0", false},
		{"largest uint32", "4294967295", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateArgValue(arg, tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateArgValue(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			}
			if err != nil {
				if !strings.Contains(err.Error(), arg.Name) {
					t.Fatalf("error %q does not name the arg %q", err, arg.Name)
				}
				if !strings.Contains(err.Error(), "4294967295") {
					t.Fatalf("error %q does not state the 0..4294967295 range", err)
				}
			}
		})
	}
}

// The same refusal through the entry point the TUI calls on submit: a uint32 arg of a
// real resource is refused before the request is built.
func TestValidateActionArgsRefusesUint32OutsideRange(t *testing.T) {
	for _, v := range []string{"-1", "4294967296"} {
		err := ValidateActionArgs("expected-node", "apply", map[string]string{
			"common_name":             "node1",
			"dp_type":                 "l4lb",
			"cpu_reserved_millicores": v,
		})
		if err == nil {
			t.Fatalf("ValidateActionArgs with cpu_reserved_millicores=%s: accepted; want refusal", v)
		}
		if !strings.Contains(err.Error(), "cpu_reserved_millicores") {
			t.Fatalf("ValidateActionArgs with cpu_reserved_millicores=%s: error %q does not name the arg", v, err)
		}
	}
	if err := ValidateActionArgs("expected-node", "apply", map[string]string{
		"common_name":             "node1",
		"dp_type":                 "l4lb",
		"cpu_reserved_millicores": "4294967295",
	}); err != nil {
		t.Fatalf("ValidateActionArgs with cpu_reserved_millicores=4294967295: %v, want accepted", err)
	}
}

// Only uint32 is split out of the integer case: a signed integer arg keeps accepting
// negative values, which is what its binder (ParseInt) accepts. No signed-integer arg is
// declared in resource.yaml today; this guards the case the check is built from.
func TestValidateArgValueSignedIntKeepsNegative(t *testing.T) {
	for _, typ := range []string{"int", "int8", "int16", "int32", "int64"} {
		arg := ArgSpec{Name: "offset", Type: typ}
		if err := validateArgValue(arg, "-1"); err != nil {
			t.Fatalf("validateArgValue int-typed %s with -1: %v, want accepted", typ, err)
		}
	}
}
