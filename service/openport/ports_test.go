package openport

import "testing"

func TestParsePorts(t *testing.T) {
	ports, err := ParsePorts([]string{"tcp:443", "udp:443", "icmp:echo"})
	if err != nil {
		t.Fatalf("ParsePorts: %v", err)
	}
	if len(ports) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(ports))
	}
	if ports[0].Protocol != "tcp" || ports[0].Port != 443 {
		t.Errorf("ports[0] = %+v, want tcp:443", ports[0])
	}
	if ports[1].Protocol != "udp" || ports[1].Port != 443 {
		t.Errorf("ports[1] = %+v, want udp:443", ports[1])
	}
	// icmp has no port; echo maps to the Port-0 sentinel the router client renders
	// as "permit icmp any host <vip> echo".
	if ports[2].Protocol != "icmp" || ports[2].Port != 0 {
		t.Errorf("ports[2] = %+v, want icmp (port 0)", ports[2])
	}

	for _, bad := range []string{"icmp:0", "icmp:1", "tcp:echo", "icmp", "sctp:100"} {
		if _, err := ParsePorts([]string{bad}); err == nil {
			t.Errorf("ParsePorts(%q) succeeded, want error", bad)
		}
	}
}

// "proto:port@<ip>" limits the permit to one IPv4 source (router1's ACL is IPv4);
// the address is normalised so the router's diff compares like with like.
func TestParsePortsSource(t *testing.T) {
	ports, err := ParsePorts([]string{"tcp:8539@203.0.113.5", "icmp:echo@203.0.113.5", "tcp:443"})
	if err != nil {
		t.Fatalf("ParsePorts: %v", err)
	}
	if ports[0].Protocol != "tcp" || ports[0].Port != 8539 || ports[0].Source != "203.0.113.5" {
		t.Errorf("ports[0] = %+v, want tcp:8539 from 203.0.113.5", ports[0])
	}
	if ports[1].Protocol != "icmp" || ports[1].Port != 0 || ports[1].Source != "203.0.113.5" {
		t.Errorf("ports[1] = %+v, want icmp echo from 203.0.113.5", ports[1])
	}
	if ports[2].Source != "" {
		t.Errorf("ports[2].Source = %q, want \"\" (any)", ports[2].Source)
	}
	for _, bad := range []string{
		"tcp:8539@",               // empty source
		"tcp:8539@203.0.113.0/24", // prefixes are not rendered
		"tcp:8539@2001:db8::1",    // IPv6: the ACL is IPv4
		"tcp:8539@::ffff:203.0.113.5",
		"tcp:8539@host",
		"tcp:8539@203.0.113.5@1.2.3.4",
	} {
		if _, err := ParsePorts([]string{bad}); err == nil {
			t.Errorf("ParsePorts(%q) succeeded, want error", bad)
		}
	}
}
