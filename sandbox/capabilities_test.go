package sandbox

import (
	"strings"
	"testing"
)

func TestCapabilityProbeParsesFunctionalChecks(t *testing.T) {
	out := strings.Join([]string{
		"ARTEX_PROBE v1",
		"C nmap 0 /usr/bin/nmap",
		"F nmap_proxy 1 stock-nmap-no-proxy-wrapper",
		"C nuclei 0 /usr/local/bin/nuclei",
		"F nuclei 127 missing",
		"P /opt/nuclei-templates 0",
		"P /opt/wordlists/api.txt 1",
		"ARTEX_PROBE_END",
	}, "\n")
	caps := ParseCapabilityProbe(out, "")
	if !caps.Known {
		t.Fatalf("probe should be known: %+v", caps)
	}
	if caps.Commands["nmap"] {
		t.Fatal("stock nmap must not count: the functional check did not see ARTEX task-proxy")
	}
	if caps.Commands["nuclei"] {
		t.Fatal("nuclei without the template tree must not count")
	}
	if caps.Paths["/opt/nuclei-templates"] {
		t.Fatal("missing template path must be false")
	}
	if !caps.Paths["/opt/wordlists/api.txt"] {
		t.Fatal("readable wordlist must be true")
	}
}

func TestCapabilityProbeNucleiNeedsTemplateTree(t *testing.T) {
	out := strings.Join([]string{
		"C nuclei 0 /usr/local/bin/nuclei",
		"F nuclei 0 Nuclei Engine Version v3.11.1",
		"P /opt/nuclei-templates 0",
		"ARTEX_PROBE_END",
	}, "\n")
	caps := ParseCapabilityProbe(out, "")
	if caps.Commands["nuclei"] {
		t.Fatal("a working nuclei binary without a readable template tree must not count as available")
	}
	if detail := caps.Details["missing:nuclei"]; !strings.Contains(detail, "template") {
		t.Fatalf("missing detail should explain the template tree: %q", detail)
	}
}

func TestCapabilityCacheKeyedByDigest(t *testing.T) {
	c := NewCapabilityCache()
	if _, ok := c.Get("sha256:a", "img"); ok {
		t.Fatal("empty cache returned a hit")
	}
	c.Set("sha256:a", "img", WorkerCapabilities{Known: true})
	if v, ok := c.Get("sha256:a", "img"); !ok || !v.Known {
		t.Fatal("same digest should hit")
	}
	if _, ok := c.Get("sha256:b", "img"); ok {
		t.Fatal("a new digest must miss and re-probe")
	}
}
