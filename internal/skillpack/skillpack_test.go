package skillpack

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSkill(t *testing.T, root, name, skillMD string, extra map[string]string) string {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(skillMD), 0o644); err != nil {
		t.Fatal(err)
	}
	for p, body := range extra {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestBuildVerifyAndDrift(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, root, "alpha", "---\nname: alpha\ndescription: first\n---\nbody\n", map[string]string{
		"scripts/run.sh":  "#!/bin/sh\necho alpha\n",
		"wordlists/a.txt": "one\ntwo\n",
	})
	writeSkill(t, root, "beta", "---\nname: beta\ndescription: second\n---\nbody\n", nil)

	m, err := Build(root)
	if err != nil {
		t.Fatal(err)
	}
	if m.Schema != ManifestSchema || len(m.Skills) != 2 {
		t.Fatalf("manifest = %+v", m)
	}
	if m.Skills[0].Name != "alpha" || m.Skills[1].Name != "beta" {
		t.Fatalf("skills not sorted: %+v", m.Skills)
	}
	if len(m.Skills[0].Files) != 3 {
		t.Fatalf("alpha files = %d, want 3", len(m.Skills[0].Files))
	}
	if report := Verify(root, m); !report.OK {
		t.Fatalf("clean verify: %+v", report)
	}

	// Tamper with a file: hash mismatch.
	if err := os.WriteFile(filepath.Join(root, "alpha", "scripts", "run.sh"), []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	report := Verify(root, m)
	if report.OK || len(report.Issues) != 1 || report.Issues[0].Kind != IssueHashMismatch || report.Issues[0].Path != "scripts/run.sh" {
		t.Fatalf("tamper report = %+v", report)
	}

	// Extra and missing files are reported in both directions.
	if err := os.WriteFile(filepath.Join(root, "beta", "extra.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "alpha", "wordlists", "a.txt")); err != nil {
		t.Fatal(err)
	}
	report = Verify(root, m)
	if report.OK || !hasIssue(report, IssueExtraFile, "beta", "extra.txt") || !hasIssue(report, IssueMissingFile, "alpha", "wordlists/a.txt") {
		t.Fatalf("drift report = %+v", report)
	}
}

func TestVerifySkillUsesManifestNameForStagedDir(t *testing.T) {
	root := t.TempDir()
	dir := writeSkill(t, root, "demo", "---\nname: demo\n---\nbody\n", map[string]string{"a.txt": "one"})
	built, err := Build(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(built.Skills) != 1 {
		t.Fatalf("skills = %d", len(built.Skills))
	}
	report := VerifySkill(dir, built.Skills[0])
	if !report.OK {
		t.Fatalf("VerifySkill should ignore the staged directory basename: %+v", report)
	}
}

func TestManifestRoundTrip(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, root, "alpha", "---\nname: alpha\ndescription: first\n---\nbody\n", map[string]string{"a.txt": "one"})
	m, err := Build(root)
	if err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(root, ManifestName)
	if err := WriteFile(lock, m); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFile(lock)
	if err != nil {
		t.Fatal(err)
	}
	if report := Verify(root, got); !report.OK {
		t.Fatalf("round-trip verify: %+v", report)
	}
}

func TestCommitNewAndOverwrite(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, root, "alpha", "old", nil)
	staged := writeSkill(t, t.TempDir(), "alpha", "new", map[string]string{"nested/file.txt": "data"})

	if _, err := Commit(root, "alpha", staged, CommitOptions{}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("commit without overwrite err = %v", err)
	}
	if body, _ := os.ReadFile(filepath.Join(root, "alpha", "SKILL.md")); string(body) != "old" {
		t.Fatalf("old skill changed after refused commit: %q", body)
	}

	res, err := Commit(root, "alpha", staged, CommitOptions{Overwrite: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Replaced || res.Name != "alpha" {
		t.Fatalf("result = %+v", res)
	}
	if body, _ := os.ReadFile(filepath.Join(root, "alpha", "SKILL.md")); string(body) != "new" {
		t.Fatalf("new skill body = %q", body)
	}
	if _, err := os.Stat(filepath.Join(root, "alpha", "nested", "file.txt")); err != nil {
		t.Fatalf("nested file missing: %v", err)
	}
	backups, _ := filepath.Glob(filepath.Join(root, ".alpha.backup-*"))
	if len(backups) != 0 {
		t.Fatalf("backup left behind: %v", backups)
	}
}

func TestCommitNewSkillAndInvalidNames(t *testing.T) {
	root := t.TempDir()
	staged := writeSkill(t, t.TempDir(), "alpha", "new", nil)
	res, err := Commit(root, "alpha", staged, CommitOptions{})
	if err != nil || res.Replaced {
		t.Fatalf("commit new = %+v, %v", res, err)
	}
	for _, name := range []string{"", ".", "..", "../alpha", "a/b", "a\\b", "C:alpha", " alpha"} {
		if _, err := Commit(root, name, staged, CommitOptions{}); err == nil {
			t.Fatalf("invalid name %q accepted", name)
		}
	}
}

func hasIssue(report Report, kind IssueKind, skill, path string) bool {
	for _, issue := range report.Issues {
		if issue.Kind == kind && issue.Skill == skill && issue.Path == path {
			return true
		}
	}
	return false
}
