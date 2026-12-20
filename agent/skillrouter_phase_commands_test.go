package agent

import (
	"path/filepath"
	"testing"
)

func skillMetasByName(t *testing.T, names ...string) []SkillMeta {
	t.Helper()
	root := filepath.Join("..", "skills")
	out := make([]SkillMeta, 0, len(names))
	for _, name := range names {
		meta, err := LoadSkillMetaFile(filepath.Join(root, name))
		if err != nil {
			t.Fatalf("load skill %s: %v", name, err)
		}
		out = append(out, meta)
	}
	return out
}

// The router only sees the phase the caller passes. A skill whose phase list is
// exploit-only must not win while the task is on recon, and the same intent must
// reach it once the task is on exploit.
func TestSkillRouterPhaseFilterUsesQueryPhase(t *testing.T) {
	metas := append(skillMetasByName(t, "web-sqli"),
		SkillMeta{Name: "exploit-only-probe", Description: "sql injection exploitation with sqlmap against web-sqli targets", Phase: []string{"exploit"}},
	)
	r := NewSkillRouter(metas)
	const intent = "exploit the sql injection with sqlmap"

	if got := topSkillName(r.Rank(SkillQuery{Phase: "recon", IntentText: intent}, 5)); got == "exploit-only-probe" {
		t.Fatalf("exploit-only skill routed during recon")
	}
	if got := topSkillName(r.Rank(SkillQuery{Phase: "exploit", IntentText: intent}, 5)); got != "exploit-only-probe" {
		t.Fatalf("exploit-only skill did not route in the exploit phase (got %q)", got)
	}
}

// An empty phase keeps the old "any phase" behavior: the worker passes "" when
// the task has no phase rows.
func TestSkillRouterEmptyPhaseMatchesEverything(t *testing.T) {
	r := NewSkillRouter([]SkillMeta{{Name: "recon-only", Description: "subdomain enumeration", Phase: []string{"recon"}}})
	if got := topSkillName(r.Rank(SkillQuery{Phase: "", IntentText: "subdomain enumeration"}, 3)); got != "recon-only" {
		t.Fatalf("empty phase filtered a skill out: %q", got)
	}
}

// web-sqli declares the vuln phase, so a vuln-phase query must find it.
func TestSkillRouterWebSQLIRoutesInVulnPhase(t *testing.T) {
	r := NewSkillRouter(skillMetasByName(t, "web-sqli"))
	got := topSkillName(r.Rank(SkillQuery{Phase: "vuln", IntentText: "confirm boolean based SQL injection in the id parameter"}, 3))
	if got != "web-sqli" {
		t.Fatalf("vuln-phase SQL injection routed to %q, want web-sqli", got)
	}
}

// requires_commands is a separate namespace from requires_tools: a skill is only
// filtered when the caller reports the worker's command set.
func TestSkillRouterRequiresCommandsFilter(t *testing.T) {
	meta := SkillMeta{
		Name:             "sqlmap-probe",
		Description:      "sql injection exploitation with sqlmap against a web endpoint",
		Phase:            []string{"vuln", "exploit"},
		RequiresCommands: []string{"sqlmap"},
	}
	r := NewSkillRouter([]SkillMeta{meta})
	const intent = "exploit the sql injection with sqlmap"

	if got := topSkillName(r.Rank(SkillQuery{
		IntentText:        intent,
		AvailableCommands: map[string]bool{"curl": true, "sqlmap": true},
	}, 3)); got != "sqlmap-probe" {
		t.Fatalf("skill was filtered even though its command exists: %q", got)
	}
	if got := topSkillName(r.Rank(SkillQuery{
		IntentText:        intent,
		AvailableCommands: map[string]bool{"curl": true},
	}, 3)); got != "" {
		t.Fatalf("skill routed without its required command: %q", got)
	}
}

// Unknown capabilities (no probe and no explicit override) must filter a skill
// that declares a command requirement: an optimistic allow would route the
// worker into a command that does not exist.
func TestSkillRouterUnknownCommandSetFiltersConservatively(t *testing.T) {
	r := NewSkillRouter([]SkillMeta{{
		Name:             "sqlmap-probe",
		Description:      "sql injection exploitation with sqlmap against a web endpoint",
		RequiresCommands: []string{"sqlmap"},
	}})
	if got := topSkillName(r.Rank(SkillQuery{IntentText: "exploit the sql injection with sqlmap"}, 3)); got != "" {
		t.Fatalf("unknown capabilities must filter a requires_commands skill, got %q", got)
	}
}

// An explicitly empty command set is knowledge, not ignorance: it must filter
// every requires_commands skill.
func TestSkillRouterEmptyCommandSetFilters(t *testing.T) {
	r := NewSkillRouter([]SkillMeta{{
		Name:             "sqlmap-probe",
		Description:      "sql injection exploitation with sqlmap against a web endpoint",
		RequiresCommands: []string{"sqlmap"},
	}})
	q := SkillQuery{IntentText: "exploit the sql injection with sqlmap", AvailableCommands: map[string]bool{}, CapabilitiesKnown: true}
	if got := topSkillName(r.Rank(q, 3)); got != "" {
		t.Fatalf("empty command set must filter, got %q", got)
	}
}
