package edgecat

import "testing"

func TestParseRecog(t *testing.T) {
	r := tarball(t, map[string]string{
		"xml/ssh_banners.xml": `<?xml version="1.0"?>
<fingerprints matches="ssh.banner" protocol="ssh">
  <fingerprint pattern="^RomSShell_([\d\.]+)$">
    <description>Allegro RomSShell SSH</description>
    <example service.version="4.62">RomSShell_4.62</example>
    <example _encoding="base64">Um9tU1NoZWxsXzUuMA==</example>
    <param pos="0" name="service.vendor" value="Allegro Software"/>
    <param pos="1" name="service.version"/>
  </fingerprint>
</fingerprints>`,
		"xml/favicons.xml": `<fingerprints><fingerprint pattern="x"><description>d</description></fingerprint></fingerprints>`,
	})
	refs, err := ParseRecogTarball(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 {
		t.Fatalf("want only the ssh fingerprint, got %+v", refs)
	}
	f := refs[0]
	if f.File != "ssh_banners.xml" || f.Protocol != "ssh" || f.Description != "Allegro RomSShell SSH" || f.Pattern != `^RomSShell_([\d\.]+)$` {
		t.Fatalf("ref %+v", f)
	}
	if len(f.Examples) != 2 || f.Examples[0] != "RomSShell_4.62" || f.Examples[1] != "RomSShell_5.0" {
		t.Fatalf("examples %q", f.Examples)
	}
	if f.Params["service.vendor"] != "Allegro Software" {
		t.Fatalf("params %v", f.Params)
	}
	if _, ok := f.Params["service.version"]; !ok {
		t.Fatalf("captured param missing: %v", f.Params)
	}
}
