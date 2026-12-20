package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func callWebTool(t *testing.T, tool actool.CoreTool, input any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatalf("marshal input: %v", err)
	}
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("%s transport error: %v", tool.Name(), err)
	}
	if res.IsError {
		t.Fatalf("%s returned error: %s", tool.Name(), res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("%s returned non-JSON: %v\n%s", tool.Name(), err, res.Flatten())
	}
	return out
}

func TestHTTPRequestToolSendsMethodHeadersAndBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 32)
		n, _ := r.Body.Read(body)
		w.Header().Set("X-Reply", "ok")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, "%s|%s|%s|%s", r.Method, r.Header.Get("X-Test"), r.URL.Query().Get("q"), string(body[:n]))
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").httpRequest(), map[string]any{
		"url":    srv.URL + "/echo?q=1",
		"method": "POST",
		"headers": map[string]string{
			"X-Test": "hello",
		},
		"body": "abc",
	})
	if got := int(out["status"].(float64)); got != http.StatusCreated {
		t.Fatalf("status = %d, want 201", got)
	}
	if got := out["body"].(string); got != "POST|hello|1|abc" {
		t.Fatalf("body = %q", got)
	}
	headers := out["headers"].(map[string]any)
	if headers["X-Reply"] != "ok" {
		t.Fatalf("X-Reply = %v", headers["X-Reply"])
	}
}

func TestHTTPRequestToolReturnsRedirectWhenNotFollowing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/final" {
			fmt.Fprint(w, "final")
			return
		}
		http.Redirect(w, r, "/final", http.StatusFound)
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").httpRequest(), map[string]any{
		"url": srv.URL + "/start",
	})
	if got := int(out["status"].(float64)); got != http.StatusFound {
		t.Fatalf("status = %d, want 302", got)
	}
	headers := out["headers"].(map[string]any)
	if headers["Location"] != "/final" {
		t.Fatalf("Location = %v", headers["Location"])
	}
}

func TestAuthzDiffToolShowsIdentityBoundary(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-User") == "bob" {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"forbidden"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"tenant":"alice","id":42}`)
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").authzDiff(), map[string]any{
		"url": srv.URL + "/api/users/42",
		"identity_a": map[string]any{
			"headers": map[string]string{"X-User": "alice"},
		},
		"identity_b": map[string]any{
			"headers": map[string]string{"X-User": "bob"},
		},
	})
	if out["verdict"] != "different" {
		t.Fatalf("verdict = %v, want different: %#v", out["verdict"], out)
	}
	if out["same_status"] != false {
		t.Fatalf("same_status = %v, want false", out["same_status"])
	}
	diffs, _ := out["differences"].([]any)
	if len(diffs) == 0 {
		t.Fatalf("differences empty: %#v", out)
	}
}

func TestAuthzDiffToolReportsJSONFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"tenant":"%s","id":42}`, r.Header.Get("X-User"))
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").authzDiff(), map[string]any{
		"url": srv.URL + "/api/users/42",
		"identity_a": map[string]any{
			"headers": map[string]string{"X-User": "alice"},
		},
		"identity_b": map[string]any{
			"headers": map[string]string{"X-User": "bob"},
		},
	})
	if out["verdict"] != "different" {
		t.Fatalf("verdict = %v, want different: %#v", out["verdict"], out)
	}
	diffs, _ := out["json_differences"].([]any)
	if len(diffs) == 0 {
		t.Fatalf("json_differences empty: %#v", out)
	}
	first := diffs[0].(map[string]any)
	if !strings.Contains(fmt.Sprint(first["path"]), "tenant") {
		t.Fatalf("first JSON diff = %#v, want tenant path", first)
	}
}

func TestParamProbeFindsErrorAndReflection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if q == "'" {
			fmt.Fprint(w, "You have an error in your SQL syntax near quote")
			return
		}
		fmt.Fprintf(w, "echo=%s", q)
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").paramProbe(), map[string]any{
		"url":      srv.URL + "/search?q=normal",
		"param":    "q",
		"payloads": []string{"'", "<script>alert(1)</script>"},
	})
	results, _ := out["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2", len(results))
	}
	first := results[0].(map[string]any)
	if !strings.Contains(fmt.Sprint(first["error_signature"]), "SQL syntax") {
		t.Fatalf("first result error_signature = %v", first["error_signature"])
	}
	second := results[1].(map[string]any)
	if second["reflected"] != true {
		t.Fatalf("second result reflected = %v", second["reflected"])
	}
	if int(out["interesting_count"].(float64)) < 2 {
		t.Fatalf("interesting_count = %v, want >= 2", out["interesting_count"])
	}
}

func TestWebToolsRegisteredOnWorker(t *testing.T) {
	names := map[string]bool{}
	for _, tool := range NewToolSet(nil, "").WorkerTools() {
		names[tool.Name()] = true
	}
	for _, want := range []string{"http_request", "authz_diff", "param_probe", "http_identity", "http_login"} {
		if !names[want] {
			t.Fatalf("WorkerTools missing %s", want)
		}
	}
	seeded := map[string]bool{}
	for _, seed := range BuiltinToolSeeds() {
		if slices.Contains(seed.Agents, "worker") {
			seeded[seed.Key] = true
		}
	}
	for _, want := range []string{"http_request", "authz_diff", "param_probe", "http_identity", "http_login"} {
		if !seeded[want] {
			t.Fatalf("BuiltinToolSeeds missing worker binding for %s", want)
		}
	}
}
