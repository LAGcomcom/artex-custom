package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDeclaredSkillMCPsReadsRequiresMCPs(t *testing.T) {
	dir := t.TempDir()
	raw := "---\nname: scopesentry\ndescription: test\nrequires_mcps: [scopesentry]\n---\n\n# body\n"
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	got := declaredSkillMCPs(dir)
	if len(got) != 1 || got[0] != "scopesentry" {
		t.Fatalf("declaredSkillMCPs = %#v, want [scopesentry]", got)
	}
	merged := appendUniqueStrings([]string{"old"}, "scopesentry", "scopesentry", " ")
	if len(merged) != 2 || merged[1] != "scopesentry" {
		t.Fatalf("appendUniqueStrings = %#v", merged)
	}
}
