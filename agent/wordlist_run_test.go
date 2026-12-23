package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// runWordlistArtifactForTest creates a real wordlist_run artifact for one test
// ToolSet. Callers use it when they need record_coverage to cite a verifiable
// run instead of the old self-reported wordlist/entries pair.
func runWordlistArtifactForTest(t *testing.T, ts *ToolSet, target string, entries int) DiscoveryWordlistRun {
	t.Helper()
	runDir := ts.runDirFor(nil)
	if runDir == "" {
		t.Fatal("runWordlistArtifactForTest: no task workspace")
	}
	if ts.ownerNode <= 0 {
		// record_coverage is worker-scoped; the manifest must cite a concrete
		// intent so the verifier can reject cross-intent replay.
		ts.SetOwnerNode(1)
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	lines := make([]string, 0, entries)
	for i := 0; i < entries; i++ {
		lines = append(lines, "path-"+strconv.Itoa(i))
	}
	wl := filepath.Join(runDir, "api-test.txt")
	if err := os.WriteFile(wl, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := ts.wordlistRun().Call(t.Context(), json.RawMessage(`{"wordlist":"api-test.txt","target":"`+target+`","threads":4,"rate":200,"max_entries":`+strconv.Itoa(entries)+`}`), &actool.ToolContext{WorkingDir: runDir})
	if err != nil || res.IsError {
		t.Fatalf("wordlist_run failed: err=%v res=%s", err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode wordlist run: %v", err)
	}
	text := func(k string) string { v, _ := out[k].(string); return v }
	number := func(k string) int { v, _ := out[k].(float64); return int(v) }
	return DiscoveryWordlistRun{
		RunID: text("run_id"), ArtifactPath: text("artifact_path"), Wordlist: text("wordlist"),
		EntriesTested: number("entries_tested"), WordlistSHA256: text("wordlist_sha256"),
		Target: text("target"), StartedAt: text("started_at"), FinishedAt: text("finished_at"),
	}
}

func testWordlistTarget(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("nope"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestWordlistRunWritesVerifiableArtifact(t *testing.T) {
	srv := testWordlistTarget(t)
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "1", "i2")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wl := filepath.Join(runDir, "api.txt")
	var entries []string
	for i := 0; i < 60; i++ {
		entries = append(entries, "path-"+strconv.Itoa(i))
	}
	if err := os.WriteFile(wl, []byte(strings.Join(entries, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "worker")
	ts.SetWorkBase(base)
	ts.SetTaskID(1)
	ts.SetOwnerNode(2)
	tool := ts.wordlistRun()
	res, err := tool.Call(t.Context(), json.RawMessage(`{"wordlist":"api.txt","target":"`+srv.URL+`","threads":2,"rate":100}`), &actool.ToolContext{WorkingDir: runDir})
	if err != nil || res.IsError {
		t.Fatalf("wordlist_run failed: err=%v res=%s", err, res.Flatten())
	}
	var out struct {
		RunID         string `json:"run_id"`
		ArtifactPath  string `json:"artifact_path"`
		EntriesTested int    `json:"entries_tested"`
		Wordlist      string `json:"wordlist"`
		WordlistSHA   string `json:"wordlist_sha256"`
		Target        string `json:"target"`
		StartedAt     string `json:"started_at"`
		FinishedAt    string `json:"finished_at"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if out.RunID == "" || out.ArtifactPath == "" || out.EntriesTested != 60 {
		t.Fatalf("unexpected run result: %+v", out)
	}
	if err := ts.verifyWordlistRun(DiscoveryWordlistRun{
		RunID: out.RunID, ArtifactPath: out.ArtifactPath, Wordlist: out.Wordlist,
		EntriesTested: out.EntriesTested, WordlistSHA256: out.WordlistSHA, Target: out.Target,
		StartedAt: out.StartedAt, FinishedAt: out.FinishedAt,
	}, srv.URL+"/"); err != nil {
		t.Fatalf("real artifact should verify: %v", err)
	}
	// A different entry count is a self-report mismatch and must be rejected.
	bad := DiscoveryWordlistRun{RunID: out.RunID, ArtifactPath: out.ArtifactPath, Wordlist: out.Wordlist, EntriesTested: out.EntriesTested + 1}
	if err := ts.verifyWordlistRun(bad, srv.URL); err == nil {
		t.Fatal("mismatched entries_tested should be rejected")
	}
}

func TestResolveWordlistPathMapsWorkerSkillRoot(t *testing.T) {
	skills := filepath.Join(t.TempDir(), "skills")
	wordlists := filepath.Join(skills, "api-recon", "wordlists")
	if err := os.MkdirAll(wordlists, 0o755); err != nil {
		t.Fatal(err)
	}
	api := filepath.Join(wordlists, "api.txt")
	if err := os.WriteFile(api, []byte("login\nadmin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SKILL_DIR", skills)
	t.Setenv("ARTEX_WORKER_SKILL_ROOT", "")

	runDir := filepath.Join(t.TempDir(), "tasks", "1", "i2")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := resolveWordlistPath(runDir, "/app/skills/api-recon/wordlists/api.txt")
	if err != nil {
		t.Fatalf("worker skill wordlist should resolve to the panel skill dir: %v", err)
	}
	if !strings.EqualFold(filepath.Clean(got), filepath.Clean(api)) {
		t.Fatalf("resolved %q, want %q", got, api)
	}
	if _, err := resolveWordlistPath(runDir, "/app/skills/api-recon/scripts/api.txt"); err == nil {
		t.Fatal("a skill script path must not be accepted as a wordlist root")
	}
}

func TestWithinDirCanonicalizesSymlinkedRoot(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(filepath.Join(real, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable on this host: %v", err)
	}
	if !withinDir(link, filepath.Join(real, "sub", "missing.txt")) {
		t.Fatal("a canonical target under a symlinked root must be inside the root")
	}
	if withinDir(link, filepath.Join(base, "outside.txt")) {
		t.Fatal("a path outside the symlinked root must be rejected")
	}
}

func TestWordlistRunMissingWordlistIsCapabilityGap(t *testing.T) {
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "1", "i2")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "worker")
	ts.SetWorkBase(base)
	ts.SetTaskID(1)
	ts.SetOwnerNode(2)
	res, err := ts.wordlistRun().Call(t.Context(), json.RawMessage(`{"wordlist":"/opt/wordlists/api.txt","target":"https://example.test"}`), &actool.ToolContext{WorkingDir: runDir})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "needs_follow_up") || !strings.Contains(res.Flatten(), "not readable") {
		t.Fatalf("missing wordlist should be reported as a capability gap: %s", res.Flatten())
	}
}

func TestDiscoveryArtifactRejectsSelfReportedWordlist(t *testing.T) {
	art := DiscoveryArtifact{
		WordlistRun:          DiscoveryWordlistRun{Wordlist: "api.txt", EntriesTested: 50},
		NestedPaths:          []string{"/a"},
		ParametersTested:     []string{"id"},
		MethodMatrix:         []string{"GET"},
		StaticDocsJSReviewed: []string{"app.js"},
	}
	missing := strings.Join(art.MissingChecks(), "; ")
	if !strings.Contains(missing, "run_id") || !strings.Contains(missing, "self-reported") {
		t.Fatalf("bare wordlist+entries must be rejected as self-reported, got %q", missing)
	}
	art.WordlistRun.RunID = "wl-1"
	art.WordlistRun.ArtifactPath = "wordlist-runs/wl-1.jsonl"
	if m := art.MissingChecks(); len(m) > 0 {
		t.Fatalf("a cited real run should pass structural checks: %v", m)
	}
}
