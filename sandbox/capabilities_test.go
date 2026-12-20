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

func TestCapabilityProbeMarksCoverageAndDoesNotPanicOnShortCLine(t *testing.T) {
	out := strings.Join([]string{
		"C curl 0 /usr/bin/curl",
		"C playwright-cli 127 not-found",
		"P /app/skills 1",
		"P /app/skills/api-recon/scripts/runtime_harvest.js 1",
		"ARTEX_PROBE_END",
	}, "\n")
	caps := ParseCapabilityProbe(out, "")
	if !caps.ProbedCommands["curl"] || !caps.ProbedCommands["playwright-cli"] {
		t.Fatalf("C lines must be recorded as probe coverage: %+v", caps.ProbedCommands)
	}
	if !caps.ProbedPaths["/app/skills/api-recon/scripts/runtime_harvest.js"] {
		t.Fatalf("P lines must be recorded as path coverage: %+v", caps.ProbedPaths)
	}
	// A malformed C line with only 3 fields used to index parts[3] and panic.
	_ = ParseCapabilityProbe("C curl 0\nARTEX_PROBE_END", "")
}

func TestProbeListsCoverDeclaredSkillRequirements(t *testing.T) {
	commands := map[string]bool{}
	for _, c := range ProbeCommands() {
		commands[c] = true
	}
	paths := map[string]bool{}
	for _, p := range ProbePaths() {
		paths[p] = true
	}
	requiredCommands := map[string]bool{
		"python3": true, "curl": true, "node": true, "npm": true,
		"ssh": true, "sshpass": true, "proxychains4": true, "nuclei": true,
		"playwright-cli": true,
	}
	for c := range requiredCommands {
		if !commands[c] {
			t.Errorf("ProbeCommands is missing declared requirement %q", c)
		}
	}
	requiredPaths := map[string]bool{
		"/app/skills/api-recon/scripts/harvest_static.py":  true,
		"/app/skills/api-recon/scripts/runtime_harvest.js": true,
		"/app/skills/api-recon/wordlists/api.txt":          true,
		"/app/skills/js-reverse/scripts/js-automation":     true,
		"/opt/nuclei-templates":                            true,
		"/workspace":                                       true,
	}
	for p := range requiredPaths {
		if !paths[p] {
			t.Errorf("ProbePaths is missing declared requirement %q", p)
		}
	}
}

func TestProbeListsAreRenderedIntoTheProbeScript(t *testing.T) {
	for _, c := range ProbeCommands() {
		if !strings.Contains(capabilityProbeScript, c) {
			t.Errorf("probe script does not contain command %q", c)
		}
	}
	for _, p := range ProbePaths() {
		if !strings.Contains(capabilityProbeScript, p) {
			t.Errorf("probe script does not contain path %q", p)
		}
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
