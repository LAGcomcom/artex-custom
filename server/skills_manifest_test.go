package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/skillpack"
)

const manifestTestSkillMD = "---\nname: demo\ndescription: manifest test skill\n---\nbody\n"

// seedManifestTestSkill creates root/<name>/SKILL.md for the manifest tests.
func seedManifestTestSkill(t *testing.T, root, name, body string) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

type skillManifestResponse struct {
	Manifest skillpack.Manifest `json:"manifest"`
	Source   string             `json:"source"`
}

// requestSkillManifest calls fsSkillManifest and decodes the JSON response.
func requestSkillManifest(t *testing.T, skillDir string) (*httptest.ResponseRecorder, skillManifestResponse) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/skills/manifest", nil)
	rr := httptest.NewRecorder()
	(&Server{skillDir: skillDir}).fsSkillManifest(rr, req)
	var out skillManifestResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode manifest response %q: %v", rr.Body.String(), err)
	}
	return rr, out
}

func TestSkillManifestGeneratedAndLock(t *testing.T) {
	dir := t.TempDir()
	seedManifestTestSkill(t, dir, "demo", manifestTestSkillMD)

	rr, out := requestSkillManifest(t, dir)
	if rr.Code != http.StatusOK {
		t.Fatalf("generated status = %d, body = %s", rr.Code, rr.Body)
	}
	if out.Source != "generated" {
		t.Fatalf("generated source = %q, want generated", out.Source)
	}
	if len(out.Manifest.Skills) != 1 || out.Manifest.Skills[0].Name != "demo" {
		t.Fatalf("generated manifest = %+v, want one demo skill", out.Manifest)
	}

	built, err := skillpack.Build(dir)
	if err != nil {
		t.Fatalf("skillpack.Build: %v", err)
	}
	if err := skillpack.WriteFile(filepath.Join(dir, skillpack.ManifestName), built); err != nil {
		t.Fatalf("write lock: %v", err)
	}

	rr, out = requestSkillManifest(t, dir)
	if rr.Code != http.StatusOK {
		t.Fatalf("lock status = %d, body = %s", rr.Code, rr.Body)
	}
	if out.Source != "lock" {
		t.Fatalf("lock source = %q, want lock", out.Source)
	}
	if len(out.Manifest.Skills) != 1 || out.Manifest.Skills[0].Name != "demo" {
		t.Fatalf("lock manifest = %+v, want one demo skill", out.Manifest)
	}
	if len(out.Manifest.Skills[0].Files) != 1 || out.Manifest.Skills[0].Files[0].Path != "SKILL.md" {
		t.Fatalf("lock files = %+v, want SKILL.md", out.Manifest.Skills[0].Files)
	}
}

// verifySkillReport calls fsVerifySkills and decodes the drift report.
func verifySkillReport(t *testing.T, skillDir string) (*httptest.ResponseRecorder, skillpack.Report) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/skills/verify", nil)
	rr := httptest.NewRecorder()
	(&Server{skillDir: skillDir}).fsVerifySkills(rr, req)
	var report skillpack.Report
	if rr.Code == http.StatusOK {
		if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
			t.Fatalf("decode verify response %q: %v", rr.Body.String(), err)
		}
	}
	return rr, report
}

func TestSkillManifestVerify(t *testing.T) {
	dir := t.TempDir()
	seedManifestTestSkill(t, dir, "demo", manifestTestSkillMD)
	notes := filepath.Join(dir, "demo", "notes.txt")
	if err := os.WriteFile(notes, []byte("original notes"), 0o644); err != nil {
		t.Fatal(err)
	}
	built, err := skillpack.Build(dir)
	if err != nil {
		t.Fatalf("skillpack.Build: %v", err)
	}
	lockPath := filepath.Join(dir, skillpack.ManifestName)
	if err := skillpack.WriteFile(lockPath, built); err != nil {
		t.Fatalf("write lock: %v", err)
	}

	rr, report := verifySkillReport(t, dir)
	if rr.Code != http.StatusOK {
		t.Fatalf("clean status = %d, body = %s", rr.Code, rr.Body)
	}
	if !report.OK || report.CheckedSkills != 1 || report.CheckedFiles != 2 {
		t.Fatalf("clean report = %+v, want ok with 1 skill / 2 files", report)
	}

	if err := os.WriteFile(notes, []byte("tampered notes"), 0o644); err != nil {
		t.Fatal(err)
	}
	rr, report = verifySkillReport(t, dir)
	if rr.Code != http.StatusOK {
		t.Fatalf("drifted status = %d, body = %s", rr.Code, rr.Body)
	}
	if report.OK {
		t.Fatalf("drifted report = %+v, want ok=false", report)
	}
	matched := false
	for _, issue := range report.Issues {
		if issue.Kind == skillpack.IssueHashMismatch && issue.Skill == "demo" && issue.Path == "notes.txt" {
			matched = true
			break
		}
	}
	if !matched {
		t.Fatalf("drifted report = %+v, want hash_mismatch for demo/notes.txt", report)
	}

	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	rr, _ = verifySkillReport(t, dir)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("missing-lock status = %d, want 404 (body %s)", rr.Code, rr.Body)
	}
	if msg, _ := decodeSkillManifestError(rr.Body.Bytes()); !strings.Contains(msg, skillpack.ManifestName) {
		t.Fatalf("missing-lock error = %q, want it to mention %s", msg, skillpack.ManifestName)
	}
}

func decodeSkillManifestError(body []byte) (string, bool) {
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		return "", false
	}
	msg, ok := out["error"].(string)
	return msg, ok
}

func TestUploadSkillHonorsRootLockAndRootSkill(t *testing.T) {
	src := t.TempDir()
	seedManifestTestSkill(t, src, "demo", manifestTestSkillMD)
	built, err := skillpack.Build(src)
	if err != nil {
		t.Fatalf("skillpack.Build: %v", err)
	}
	lock, err := json.Marshal(built)
	if err != nil {
		t.Fatalf("marshal lock: %v", err)
	}
	data := buildZip(t,
		zipFile{name: skillpack.ManifestName, body: string(lock), method: 0},
		zipFile{name: "SKILL.md", body: manifestTestSkillMD, method: 0},
	)
	dest := t.TempDir()
	rr, out := uploadZip(t, dest, "demo.zip", data)
	if rr.Code != http.StatusCreated {
		t.Fatalf("root lock upload status = %d, body = %s", rr.Code, rr.Body)
	}
	if out["name"] != "demo" {
		t.Fatalf("root lock upload name = %v, want demo", out["name"])
	}
	if _, err := os.Stat(filepath.Join(dest, "demo", "skills.lock.json")); !os.IsNotExist(err) {
		t.Fatalf("root lock was copied into the staged skill (err=%v)", err)
	}
}

func TestUploadSkillHonorsLock(t *testing.T) {
	src := t.TempDir()
	seedManifestTestSkill(t, src, "demo", manifestTestSkillMD)
	built, err := skillpack.Build(src)
	if err != nil {
		t.Fatalf("skillpack.Build: %v", err)
	}
	lock, err := json.Marshal(built)
	if err != nil {
		t.Fatalf("marshal lock: %v", err)
	}

	goodZip := buildZip(t,
		zipFile{name: skillpack.ManifestName, body: string(lock), method: 0},
		zipFile{name: "demo/SKILL.md", body: manifestTestSkillMD, method: 0},
	)
	dest := t.TempDir()
	rr, out := uploadZip(t, dest, "demo.zip", goodZip)
	if rr.Code != http.StatusCreated {
		t.Fatalf("locked upload status = %d, body = %s", rr.Code, rr.Body)
	}
	if out["name"] != "demo" {
		t.Fatalf("locked upload name = %v, want demo", out["name"])
	}
	installed, err := os.ReadFile(filepath.Join(dest, "demo", "SKILL.md"))
	if err != nil {
		t.Fatalf("installed SKILL.md: %v", err)
	}
	if string(installed) != manifestTestSkillMD {
		t.Fatalf("installed SKILL.md = %q, want the uploaded body", installed)
	}

	mismatchedMD := "---\nname: demo\ndescription: manifest test skill\n---\ntampered body\n"
	badZip := buildZip(t,
		zipFile{name: skillpack.ManifestName, body: string(lock), method: 0},
		zipFile{name: "demo/SKILL.md", body: mismatchedMD, method: 0},
	)
	badDest := t.TempDir()
	rr, out = uploadZip(t, badDest, "demo.zip", badZip)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("mismatched upload status = %d, want 400 (body %s)", rr.Code, rr.Body)
	}
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, skillpack.ManifestName) || !strings.Contains(msg, "does not match") {
		t.Fatalf("mismatched upload error = %q, want lock/manifest validation", msg)
	}
	if entries, _ := os.ReadDir(badDest); len(entries) != 0 {
		t.Fatalf("mismatched upload left files behind: %v", entries)
	}
}
