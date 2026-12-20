package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestDiscoveryCoverageCrossHostAndMinimumWordlist(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("discovery-scope", "Enumerate routes on https://main.lab.local", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	as := d.Assets()
	workerTS := NewToolSet(store, "worker#1")
	workerTS.SetTaskID(task.ID)
	workerTS.SetAssetStore(as, as.Companies())
	workerTS.SetWorkBase(t.TempDir())
	srv := testWordlistTarget(t)
	run := runWordlistArtifactForTest(t, workerTS, srv.URL, 126)
	plannerTS := NewToolSet(store, "planner")
	plannerTS.SetTaskID(task.ID)
	plannerTS.SetAssetStore(as, as.Companies())

	// 1. A tiny 1-entry wordlist run CANNOT satisfy criterion (a).
	tinyCov := json.RawMessage(`{
		"surface": "https://main.lab.local/",
		"risk_area": "route_discovery",
		"outcome": "no_issue_found",
		"evidence": "tested 1 path",
		"discovery_artifact": {
			"wordlist_run": {"wordlist": "skills/api-recon/wordlists/api.txt", "entries_tested": 1},
			"nested_paths": ["/api/v1"],
			"parameters_tested": ["id"],
			"method_matrix": ["GET", "POST"],
			"static_docs_js_reviewed": ["/docs"]
		}
	}`)
	res, err := workerTS.recordCoverage().Call(t.Context(), tinyCov, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "(a)") {
		t.Fatalf("expected tiny 1-entry wordlist run rejected for (a), got err=%v res=%s", err, res.Flatten())
	}

	// 2. Complete coverage on main.lab.local unlocks exhaustion on main.lab.local ONLY.
	mainCov := json.RawMessage(fmt.Sprintf(`{
		"surface": %q,
		"risk_area": "route_discovery",
		"outcome": "no_issue_found",
		"evidence": "full 5-part discovery on main",
		"discovery_artifact": {
			"wordlist_run": {"wordlist": %q, "entries_tested": %d, "run_id": %q, "artifact_path": %q, "discovered": ["/api/v1/users"]},
			"nested_paths": ["/api/v1/users/profile"],
			"parameters_tested": ["id", "role"],
			"method_matrix": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
			"static_docs_js_reviewed": ["/docs", "/static/app.js"]
		}
	}`, srv.URL, run.Wordlist, run.EntriesTested, run.RunID, run.ArtifactPath))
	if res, err := workerTS.recordCoverage().Call(t.Context(), mainCov, nil); err != nil || res.IsError {
		t.Fatalf("expected complete main.lab.local discovery coverage accepted, got err=%v res=%s", err, res.Flatten())
	}

	// Cross-host exhaustion claim for estate.lab.local MUST STILL be rejected!
	estateHyp := json.RawMessage(`{"hypothesis":"Discover routes on https://estate.lab.local/","status":"closed","close_reason":"route space exhausted on estate.lab.local; no more API routes"}`)
	res, err = plannerTS.upsertHypothesis().Call(t.Context(), estateHyp, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "estate.lab.local") {
		t.Fatalf("expected main.lab.local coverage NOT to unlock estate.lab.local hypothesis close, got err=%v res=%s", err, res.Flatten())
	}

	estateFact := json.RawMessage(`{"facts":[{"summary":"Route space exhausted on https://estate.lab.local/: all 404","detail":"probed estate.lab.local","evidence":"404","confidence":"observed","source":"tool_output"}]}`)
	res, err = workerTS.recordFact().Call(t.Context(), estateFact, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "estate.lab.local") {
		t.Fatalf("expected main.lab.local coverage NOT to unlock estate.lab.local record_fact exhaustion, got err=%v res=%s", err, res.Flatten())
	}

	estateGoalMet := json.RawMessage(`{"reason":"Route space exhausted on estate.lab.local"}`)
	res, err = plannerTS.goalMet().Call(t.Context(), estateGoalMet, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "estate.lab.local") {
		t.Fatalf("expected main.lab.local coverage NOT to unlock estate.lab.local goal_met, got err=%v res=%s", err, res.Flatten())
	}

	// Same-host exhaustion claim on main.lab.local succeeds.
	mainHyp := json.RawMessage(fmt.Sprintf(`{"hypothesis":"Discover routes on %s","status":"closed","close_reason":"route space exhausted on main.lab.local"}`, srv.URL))
	if res, err := plannerTS.upsertHypothesis().Call(t.Context(), mainHyp, nil); err != nil || res.IsError {
		t.Fatalf("expected same-host main.lab.local exhaustion accepted, got err=%v res=%s", err, res.Flatten())
	}
}

func TestDiscoveryClaimHostExtractionExcludesIPsAndVersions(t *testing.T) {
	got := extractDiscoveryClaimHosts("https://app.lab.local 10.0.0.8 v1.2.3 123 1.2.3.4")
	if len(got) != 1 || got[0] != "app.lab.local" {
		t.Fatalf("host extraction = %#v, want only app.lab.local", got)
	}
}

func TestDiscoveryClaimRecognizesChineseExhaustion(t *testing.T) {
	for _, claim := range []string{
		"路由空间已穷尽，没有更多 API 路由",
		"接口已全部测完，没有更多路由",
		"已穷尽所有路由",
	} {
		if !isRouteExhaustionClaim(claim) {
			t.Fatalf("Chinese exhaustion claim not recognized: %q", claim)
		}
	}
}

func completeDiscoveryArtifactForGate() DiscoveryArtifact {
	return DiscoveryArtifact{
		WordlistRun:          DiscoveryWordlistRun{Wordlist: "api.txt", EntriesTested: 50, RunID: "wl-1-1234567890123456789-abcdefabcdef"},
		NestedPaths:          []string{"/api/v1"},
		ParametersTested:     []string{"id"},
		MethodMatrix:         []string{"GET"},
		StaticDocsJSReviewed: []string{"app.js"},
	}
}

func TestDiscoveryClaimWithoutHostDoesNotUseAnyCoverage(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("discovery-no-host", "probe the application", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	if _, err := recordDiscoveryCoverageFact(store, 0, "https://app.lab.local", completeDiscoveryArtifactForGate()); err != nil {
		t.Fatal(err)
	}
	if missingDiscoveryCoverageErrorForClaim(store, "route space exhausted; no more API routes") == nil {
		t.Fatal("a hostless claim must not be unlocked by any complete coverage")
	}
}

func TestDiscoveryClaimBindsExplicitArtifactID(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("discovery-artifact-id", "probe https://app.lab.local", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	idA, err := recordDiscoveryCoverageFact(store, 0, "https://app.lab.local", completeDiscoveryArtifactForGate())
	if err != nil {
		t.Fatal(err)
	}
	idB, err := recordDiscoveryCoverageFact(store, 0, "https://other.lab.local", completeDiscoveryArtifactForGate())
	if err != nil {
		t.Fatal(err)
	}
	good := fmt.Sprintf("route space exhausted on app.lab.local discovery_artifact_id=%d", idA)
	if err := missingDiscoveryCoverageErrorForClaim(store, good); err != nil {
		t.Fatalf("matching artifact id should pass: %v", err)
	}
	bad := fmt.Sprintf("route space exhausted on app.lab.local discovery_artifact_id=%d", idB)
	if err := missingDiscoveryCoverageErrorForClaim(store, bad); err == nil {
		t.Fatal("an artifact id for another host must not pass")
	}
}

func TestDiscoveryCoverageScanFindsOlderFactsPast500(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("discovery-pages", "probe https://app.lab.local", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	if _, err := recordDiscoveryCoverageFact(store, 0, "https://app.lab.local", completeDiscoveryArtifactForGate()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 520; i++ {
		if _, err := store.AddNode(db.KindFact, map[string]any{"summary": fmt.Sprintf("noise %d", i), "source": "tool_output", "confidence": "observed"}, 0, "confirmed", "system", nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := missingDiscoveryCoverageErrorForClaim(store, "route space exhausted on app.lab.local"); err != nil {
		t.Fatalf("older coverage must be found past the first 500 facts: %v", err)
	}
}
