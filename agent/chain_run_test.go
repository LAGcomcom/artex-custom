package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A probe step runs, passes, and the chain stops at the first step that is a
// judgement call rather than pretending it can do it alone.
func TestChainRunExecutesProbeAndStopsAtManual(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/actuator/env" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"activeProfiles":[],"propertySources":[{"name":"systemEnvironment"}]}`)
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").chainRun(), map[string]any{
		"chain_id": "actuator-to-shell",
		"target":   srv.URL,
	})
	if out["status"] != "manual" {
		t.Fatalf("status = %v, want manual: %#v", out["status"], out)
	}
	if got := int(out["stopped_at"].(float64)); got != 2 {
		t.Fatalf("stopped_at = %d, want 2", got)
	}
	ran := out["ran"].([]any)
	if len(ran) != 1 {
		t.Fatalf("ran %d steps, want 1", len(ran))
	}
	first := ran[0].(map[string]any)
	if first["ok"] != true {
		t.Fatalf("first step did not pass: %#v", first)
	}
	next := out["next"].(map[string]any)
	if int(next["step"].(float64)) != 2 || next["probe"] != nil {
		t.Fatalf("next = %#v, want the manual heapdump step", next)
	}
}

func TestChainRunStopsWhenTheBodyDoesNotMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>Whitelabel Error Page</body></html>")
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").chainRun(), map[string]any{
		"chain_id": "actuator-to-shell",
		"target":   srv.URL,
	})
	if out["status"] != "failed" {
		t.Fatalf("status = %v, want failed: %#v", out["status"], out)
	}
	first := out["ran"].([]any)[0].(map[string]any)
	if first["ok"] != false {
		t.Fatalf("a Whitelabel page passed: %#v", first)
	}
	checks := fmt.Sprint(first["checks"])
	if !strings.Contains(checks, "propertySources") {
		t.Errorf("the failure does not say which condition failed: %v", checks)
	}
}

func TestChainRunBlocksOnUnfilledPlaceholders(t *testing.T) {
	out := callWebTool(t, NewToolSet(nil, "").chainRun(), map[string]any{
		"chain_id": "jenkins-to-shell",
		"target":   "http://10.0.0.9:8080",
	})
	if out["status"] != "blocked" {
		t.Fatalf("status = %v, want blocked: %#v", out["status"], out)
	}
	missing := fmt.Sprint(out["missing"])
	if !strings.Contains(missing, "USER") || !strings.Contains(missing, "PASSWORD") {
		t.Fatalf("missing = %v, want USER and PASSWORD", missing)
	}
	if ran := out["ran"].([]any); len(ran) != 0 {
		t.Fatalf("a blocked chain sent %d request(s)", len(ran))
	}
}

func TestChainRunDryRunDoesNotSend(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("dry_run sent a request to %s", r.URL.Path)
	}))
	defer srv.Close()
	out := callWebTool(t, NewToolSet(nil, "").chainRun(), map[string]any{
		"chain_id": "actuator-to-shell",
		"target":   srv.URL,
		"dry_run":  true,
	})
	steps := out["steps"].([]any)
	if len(steps) != 5 {
		t.Fatalf("dry_run listed %d steps, want 5", len(steps))
	}
	if steps[0].(map[string]any)["runnable"] != true {
		t.Fatalf("step 1 is not runnable: %#v", steps[0])
	}
	if steps[1].(map[string]any)["runnable"] != false {
		t.Fatalf("step 2 should need a human: %#v", steps[1])
	}
}

func TestChainRunUploadNeedsTheEndpointVariable(t *testing.T) {
	out := callWebTool(t, NewToolSet(nil, "").chainRun(), map[string]any{
		"chain_id": "upload-to-shell",
		"target":   "http://10.0.0.9",
	})
	if out["status"] != "blocked" {
		t.Fatalf("status = %v, want blocked: %#v", out["status"], out)
	}
	missing := fmt.Sprint(out["missing"])
	if !strings.Contains(missing, "UPLOAD_ENDPOINT") {
		t.Fatalf("missing = %v, want UPLOAD_ENDPOINT", missing)
	}
}

func TestChainRunUploadProbeSendsMultipart(t *testing.T) {
	var gotName, gotType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f, hdr, err := r.FormFile("f")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer f.Close()
		gotName, gotType = hdr.Filename, hdr.Header.Get("Content-Type")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"stored":"/uploads/probe.txt"}`)
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").chainRun(), map[string]any{
		"chain_id": "upload-to-shell",
		"target":   srv.URL,
		"vars":     map[string]string{"UPLOAD_ENDPOINT": "/upload"},
	})
	if out["status"] != "manual" {
		t.Fatalf("status = %v, want manual: %#v", out["status"], out)
	}
	if gotName != "probe.php.jpg" {
		t.Fatalf("final probe filename = %q, want probe.php.jpg", gotName)
	}
	if gotType != "image/jpeg" {
		t.Fatalf("final probe content type = %q, want image/jpeg", gotType)
	}
}
