package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestParseCapabilityProbeDistinguishesStockNmapAndMissingNuclei(t *testing.T) {
	out := strings.Join([]string{
		"C bash 0 /bin/bash",
		"C curl 0 /usr/bin/curl",
		"F curl 0 curl 8.0",
		"C nmap 0 /usr/bin/nmap",
		"F nmap_proxy 1 stock-nmap-no-proxy-wrapper",
		"C nuclei 0 /usr/local/bin/nuclei",
		"F nuclei 127 missing",
		"P /opt/nuclei-templates 0",
		"P /opt/wordlists/api.txt 1",
		"E NUCLEI_TEMPLATES_DIR 0",
		"ARTEX_PROBE_END",
	}, "\n")
	caps := ParseCapabilityProbe(out, "")
	if !caps.Known {
		t.Fatalf("probe should be known: %+v", caps)
	}
	if caps.Commands["nmap"] {
		t.Fatal("stock nmap must not count as an available nmap (no ARTEX task-proxy wrapper)")
	}
	if caps.Commands["nuclei"] {
		t.Fatal("nuclei without its template tree/version check must be missing")
	}
	if caps.Paths["/opt/nuclei-templates"] {
		t.Fatal("missing template path must be false")
	}
	if !caps.Paths["/opt/wordlists/api.txt"] {
		t.Fatal("readable wordlist path should be true")
	}
}

func TestParseCapabilityProbeAcceptsArtexNmap(t *testing.T) {
	out := "C nmap 0 /usr/local/bin/nmap\nF nmap_proxy 0 ARTEX task-proxy\nC nuclei 0 /usr/local/bin/nuclei\nF nuclei 0 Nuclei Engine Version v3.11.1\nP /opt/nuclei-templates 1\nARTEX_PROBE_END\n"
	caps := ParseCapabilityProbe(out, "")
	if !caps.Commands["nmap"] || !caps.Commands["nuclei"] {
		t.Fatalf("ARTEX nmap and working nuclei should be available: %+v", caps)
	}
	if !caps.Paths["/opt/nuclei-templates"] {
		t.Fatal("readable template tree should be true")
	}
}

func TestParseCapabilityProbeIncompleteIsUnknown(t *testing.T) {
	caps := ParseCapabilityProbe("C curl 0 /usr/bin/curl\n", "boom")
	if caps.Known {
		t.Fatal("an incomplete probe must be Known=false")
	}
	if !strings.Contains(caps.Reason, "incomplete") {
		t.Fatalf("error should explain the incomplete probe: %q", caps.Reason)
	}
}

func TestCommandOverrideSemantics(t *testing.T) {
	base := CapabilityView{Known: true, Commands: map[string]bool{"curl": true, "sqlmap": true}}
	t.Setenv("ARTEX_WORKER_COMMANDS", "")
	empty := applyCommandOverride(base)
	if !empty.Known || len(empty.Commands) != 0 {
		t.Fatalf("empty override must be Known=true with an empty command set, got %+v", empty)
	}
	t.Setenv("ARTEX_WORKER_COMMANDS", "curl")
	ones := applyCommandOverride(base)
	if !ones.Known || !ones.Commands["curl"] || ones.Commands["sqlmap"] {
		t.Fatalf("list override was not applied: %+v", ones)
	}
}

func TestEvaluateSkillConservativeWhenUnknown(t *testing.T) {
	meta := SkillMeta{Name: "nuclei-scan", RequiresCommands: []string{"nuclei"}}
	if ev := EvaluateSkill(meta, UnknownCapabilityView("probe failed"), ""); ev.OK {
		t.Fatal("unknown capabilities must filter a requires_commands skill")
	}
	plain := SkillMeta{Name: "finding-evidence"}
	if ev := EvaluateSkill(plain, UnknownCapabilityView("probe failed"), ""); !ev.OK {
		t.Fatal("a skill without requirements should remain usable when the probe is unknown")
	}
}

func TestEvaluateSkillNucleiRequiresTemplatePath(t *testing.T) {
	meta := SkillMeta{Name: "nuclei-scan", RequiresCommands: []string{"nuclei"}, RequiresPaths: []string{"/opt/nuclei-templates"}}
	caps := CapabilityView{Known: true, Commands: map[string]bool{"nuclei": true}, Paths: map[string]bool{}}
	if ev := EvaluateSkill(meta, caps, ""); ev.OK {
		t.Fatal("nuclei-scan must be filtered when /opt/nuclei-templates is unreadable")
	}
	caps.Paths["/opt/nuclei-templates"] = true
	if ev := EvaluateSkill(meta, caps, ""); !ev.OK {
		t.Fatalf("nuclei-scan should be available when both requirements exist: %+v", ev)
	}
}

func TestEvaluateSkillJavaJarModeNeedsMCP(t *testing.T) {
	meta := SkillMeta{
		Name:             "java-auth-audit",
		RequiresCommands: []string{"python3", "curl"},
		Modes: []SkillModeRequirement{{
			Name:         "jar",
			Keywords:     []string{"jar", "decompile"},
			RequiresMCPs: []string{"java-decompile-mcp"},
		}},
	}
	base := CapabilityView{Known: true, Commands: map[string]bool{"python3": true, "curl": true}, Paths: map[string]bool{}, MCPs: map[string]bool{}}
	if ev := EvaluateSkill(meta, base, "audit this source tree"); !ev.OK {
		t.Fatalf("source mode should be available without the MCP: %+v", ev)
	}
	ev := EvaluateSkill(meta, base, "decompile this app.jar and audit the auth filter")
	if ev.OK || !strings.Contains(strings.Join(ev.Missing, ";"), "java-decompile-mcp") {
		t.Fatalf("jar mode without the MCP must report the missing MCP: %+v", ev)
	}
	base.MCPs["java-decompile-mcp"] = true
	if ev := EvaluateSkill(meta, base, "decompile this app.jar"); !ev.OK {
		t.Fatalf("jar mode should be available when the MCP exists: %+v", ev)
	}
}

func TestEvaluateSkillOptionalModeFallsBack(t *testing.T) {
	meta := SkillMeta{
		Name:             "api-recon",
		RequiresCommands: []string{"python3"},
		Modes: []SkillModeRequirement{{
			Name:             "depth",
			Keywords:         []string{"depth", "puppeteer"},
			RequiresCommands: []string{"node", "npm"},
			Optional:         true,
		}},
	}
	caps := CapabilityView{Known: true, Commands: map[string]bool{"python3": true}, Paths: map[string]bool{}, MCPs: map[string]bool{}}
	ev := EvaluateSkill(meta, caps, "run a depth puppeteer harvest")
	if !ev.OK {
		t.Fatalf("an optional unavailable mode must not hide the base skill: %+v", ev)
	}
	if len(ev.Notes) == 0 || !strings.Contains(strings.Join(ev.Notes, ";"), "depth") {
		t.Fatalf("optional mode gap should be reported as a note: %+v", ev)
	}
}

func TestGateSkillToolBlocksBodyBeforeInjection(t *testing.T) {
	inner := actool.Build(actool.Spec{
		Name:   "Skill",
		Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("SECRET SKILL BODY"), nil
		},
	})
	meta := SkillMeta{Name: "nuclei-scan", RequiresCommands: []string{"nuclei"}}
	gate := GateSkillTool(inner, []SkillMeta{meta}, CapabilityView{Known: true, Commands: map[string]bool{}, Paths: map[string]bool{}})
	res, err := gate.Call(context.Background(), json.RawMessage(`{"name":"nuclei-scan"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || strings.Contains(res.Flatten(), "SECRET") {
		t.Fatalf("missing capability must refuse without leaking the body: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "nuclei") {
		t.Fatalf("refusal should name the missing requirement: %s", res.Flatten())
	}
}

func TestRenderSkillBlockExpandsSkillDir(t *testing.T) {
	meta := SkillMeta{Name: "api-recon", Description: "api recon", Dir: "/app/skills/api-recon", Body: "run ${SKILL_DIR}/scripts/harvest_static.py"}
	block := RenderSkillBlock([]SkillMatch{{Meta: meta, Score: 1}})
	if !strings.Contains(block, "/app/skills/api-recon/scripts/harvest_static.py") || strings.Contains(block, "${SKILL_DIR}") {
		t.Fatalf("worker-visible skill dir was not substituted: %s", block)
	}
}
