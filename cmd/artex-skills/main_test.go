package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTestSkill(t *testing.T, root, name, body string) string {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestManifestVerifyAndInstall(t *testing.T) {
	root := t.TempDir()
	writeTestSkill(t, root, "demo", "---\nname: demo\ndescription: test\n---\nbody\n")
	if code := run([]string{"manifest", "-root", root}); code != 0 {
		t.Fatalf("manifest exit = %d", code)
	}
	if _, err := os.Stat(filepath.Join(root, "skills.lock.json")); err != nil {
		t.Fatalf("lock missing: %v", err)
	}
	if code := run([]string{"verify", "-root", root}); code != 0 {
		t.Fatalf("clean verify exit = %d", code)
	}
	if err := os.WriteFile(filepath.Join(root, "demo", "SKILL.md"), []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"verify", "-root", root}); code != 1 {
		t.Fatalf("drift verify exit = %d, want 1", code)
	}

	staged := writeTestSkill(t, t.TempDir(), "demo", "---\nname: demo\ndescription: test\n---\nnew body\n")
	if code := run([]string{"install", "-root", root, "-name", "demo", "-from", staged, "-overwrite"}); code != 0 {
		t.Fatalf("install exit = %d", code)
	}
	body, err := os.ReadFile(filepath.Join(root, "demo", "SKILL.md"))
	if err != nil || string(body) != "---\nname: demo\ndescription: test\n---\nnew body\n" {
		t.Fatalf("installed body = %q, err=%v", body, err)
	}
}

func TestInstallAcceptsStagingDirWithDifferentName(t *testing.T) {
	root := t.TempDir()
	body := "---\nname: demo\ndescription: test\n---\nbody\n"
	writeTestSkill(t, root, "demo", body)
	if code := run([]string{"manifest", "-root", root}); code != 0 {
		t.Fatalf("manifest exit = %d", code)
	}
	staged := writeTestSkill(t, t.TempDir(), "staged-copy", body)
	if code := run([]string{"install", "-root", root, "-name", "demo", "-from", staged, "-manifest", filepath.Join(root, "skills.lock.json"), "-overwrite"}); code != 0 {
		t.Fatalf("install with renamed staging dir exit = %d", code)
	}
}
