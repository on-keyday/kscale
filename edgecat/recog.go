package edgecat

import (
	"encoding/base64"
	"encoding/xml"
	"io"
	"path"
	"strings"
)

// RecogRef is one Recog fingerprint: how a real product answers on a protocol.
type RecogRef struct {
	File, Protocol, Description, Pattern string
	Params                               map[string]string
	Examples                             []string
}

// recogProtocols maps the Recog files read to the protocol they describe; other
// files (favicons, HTML titles, certificates, ...) are not banners of a protocol
// a probe speaks, and are not read.
var recogProtocols = map[string]string{
	"ssh_banners.xml":    "ssh",
	"ftp_banners.xml":    "ftp",
	"smtp_banners.xml":   "smtp",
	"http_servers.xml":   "http",
	"rtsp_servers.xml":   "rtsp",
	"telnet_banners.xml": "telnet",
	"mysql_banners.xml":  "mysql",
	"smb_native_os.xml":  "smb",
	"pop_banners.xml":    "pop3",
	"imap_banners.xml":   "imap",
	"sip_banners.xml":    "sip",
	"ntp_banners.xml":    "ntp",
}

type recogFile struct {
	Fingerprints []struct {
		Pattern     string `xml:"pattern,attr"`
		Description string `xml:"description"`
		Examples    []struct {
			Encoding string `xml:"_encoding,attr"`
			Text     string `xml:",chardata"`
		} `xml:"example"`
		Params []struct {
			Name  string `xml:"name,attr"`
			Value string `xml:"value,attr"`
		} `xml:"param"`
	} `xml:"fingerprint"`
}

// ParseRecogTarball reads a Recog archive (GitHub tarball): xml/*.xml files listed
// in recogProtocols.
func ParseRecogTarball(r io.Reader) ([]RecogRef, error) {
	var refs []RecogRef
	err := walkTarball(r, func(name string) bool {
		return path.Dir(name) == "xml" && recogProtocols[path.Base(name)] != ""
	}, func(name string, body []byte) error {
		file := path.Base(name)
		var f recogFile
		if err := xml.Unmarshal(body, &f); err != nil {
			return nil // one broken file does not stop the others
		}
		for _, fp := range f.Fingerprints {
			ref := RecogRef{File: file, Protocol: recogProtocols[file], Description: strings.TrimSpace(fp.Description),
				Pattern: fp.Pattern, Params: map[string]string{}}
			for _, p := range fp.Params {
				ref.Params[p.Name] = p.Value
			}
			for _, ex := range fp.Examples {
				text := ex.Text
				if ex.Encoding == "base64" {
					d, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
					if err != nil {
						continue
					}
					text = string(d)
				}
				ref.Examples = append(ref.Examples, text)
			}
			refs = append(refs, ref)
		}
		return nil
	})
	return refs, err
}
