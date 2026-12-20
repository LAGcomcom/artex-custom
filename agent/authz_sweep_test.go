package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// The verdict is the whole judgement of the tool; every branch is pinned here so
// a change in one direction cannot silently turn a 403 into a leak.
func TestAuthzSweepVerdict(t *testing.T) {
	cell := func(status int, sha, errMsg string) authzCell {
		return authzCell{Status: status, SHA: sha, Err: errMsg}
	}
	cases := []struct {
		name        string
		base, other authzCell
		want        string
	}{
		{"owner and stranger get the same bytes", cell(200, "ab", ""), cell(200, "ab", ""), "allowed"},
		{"2xx but different bytes", cell(200, "ab", ""), cell(200, "cd", ""), "different"},
		{"stranger refused", cell(200, "ab", ""), cell(403, "", ""), "denied"},
		{"stranger unauthorised", cell(200, "ab", ""), cell(401, "", ""), "denied"},
		{"owner refused, stranger allowed", cell(403, "", ""), cell(200, "ab", ""), "different"},
		{"both refused", cell(403, "", ""), cell(404, "", ""), "unknown"},
		{"request failed", cell(200, "ab", ""), cell(0, "", "dial: refused"), "unknown"},
		{"baseline failed but other worked", cell(0, "", "timeout"), cell(200, "ab", ""), "different"},
		{"baseline failed, other failed too", cell(0, "", "timeout"), cell(0, "", "timeout"), "unknown"},
		{"3xx is not allowed", cell(200, "ab", ""), cell(302, "", ""), "denied"},
	}
	for _, c := range cases {
		if got := authzSweepVerdict(c.base, c.other); got != c.want {
			t.Fatalf("%s: verdict = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestAuthzURLsFromJSONL(t *testing.T) {
	body := strings.Join([]string{
		"{\"key\":\"1\",\"url\":\"https://h/b\",\"status\":200}",
		"{\"key\":\"2\",\"url\":\"https://h/a\",\"status\":200}",
		"{\"key\":\"3\",\"url\":\"https://h/b\",\"status\":404}",
		"not json at all",
		"{\"key\":\"4\",\"status\":200}",
	}, "\n") + "\n"
	got, err := authzURLsFromJSONL(strings.NewReader(body), 100)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 2 || got[0] != "https://h/a" || got[1] != "https://h/b" {
		t.Fatalf("urls = %v, want the two distinct ones, sorted", got)
	}
	if capped, _ := authzURLsFromJSONL(strings.NewReader(body), 1); len(capped) != 1 {
		t.Fatalf("cap ignored: %v", capped)
	}
}

// End to end: two identities (anon and the empty name are both credential-less,
// so they must land on the same bytes), the cells reach the artifact file, and
// the matrix store is left alone when record_matrix is off.
func TestAuthzSweepReplaysAndRecords(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/own":
			fmt.Fprint(w, "{\"id\":1,\"owner\":\"me\"}")
		case "/api/other":
			fmt.Fprint(w, "{\"id\":2,\"owner\":\"you\"}")
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	base, runDir := dataProfileFixture(t)
	artifact := strings.Join([]string{
		"{\"key\":\"1\",\"url\":\"" + srv.URL + "/api/own\",\"status\":200}",
		"{\"key\":\"2\",\"url\":\"" + srv.URL + "/api/other\",\"status\":200}",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(runDir, "h.jsonl"), []byte(artifact), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	tsx := NewToolSet(&db.ExplorationStore{}, "worker-1")
	tsx.SetWorkBase(base)
	tool := tsx.authzSweep()
	in, _ := json.Marshal(map[string]any{
		"from_artifact": "h.jsonl",
		"identities":    []string{"anon", ""},
		"rps":           50, "concurrency": 4,
		"record_matrix": false,
		"output":        "az.jsonl",
	})
	res, err := tool.Call(context.Background(), in, &actool.ToolContext{WorkingDir: runDir})
	if err != nil {
		t.Fatalf("authz_sweep: %v", err)
	}
	if res.IsError {
		t.Fatalf("authz_sweep refused: %s", res.Flatten())
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, res.Flatten())
	}
	if numAt(got, "urls") != 2 || numAt(got, "tested") != 4 {
		t.Fatalf("urls/tested = %v/%v, want 2/4\n%s", numAt(got, "urls"), numAt(got, "tested"), res.Flatten())
	}
	// Same credentials, same bytes -> the second identity is "allowed" on both.
	if n := numAt(got, "verdicts", "allowed"); n != 2 {
		t.Fatalf("verdicts.allowed = %v, want 2\n%s", n, res.Flatten())
	}
	leads, _ := got["leads"].([]any)
	if len(leads) != 2 {
		t.Fatalf("leads = %v, want 2 allowed cells\n%s", leads, res.Flatten())
	}
	first, _ := leads[0].(map[string]any)
	if b, _ := first["same_body"].(bool); !b {
		t.Fatalf("the lead should carry same_body=true: %v", first)
	}
	if strings.Contains(res.Flatten(), "owner\":\"me") {
		t.Fatalf("a body reached the result:\n%s", res.Flatten())
	}
	if numAt(got, "matrix_written") != 0 {
		t.Fatalf("record_matrix=false still wrote %v cells", numAt(got, "matrix_written"))
	}

	data, err := os.ReadFile(filepath.Join(runDir, "az.jsonl"))
	if err != nil {
		t.Fatalf("read artifact: %v", err)
	}
	if n := len(strings.Split(strings.TrimSpace(string(data)), "\n")); n != 4 {
		t.Fatalf("artifact has %d cells, want 4\n%s", n, data)
	}
}

// A sweep where every request fails must still write the artifact and say so,
// instead of returning an empty success that reads like "no differences found".
func TestAuthzSweepReportsRequestFailures(t *testing.T) {
	base, runDir := dataProfileFixture(t)
	tsx := NewToolSet(&db.ExplorationStore{}, "worker-1")
	tsx.SetWorkBase(base)
	tool := tsx.authzSweep()
	in, _ := json.Marshal(map[string]any{
		"urls":          []string{"http://127.0.0.1:1/nothing"},
		"identities":    []string{"anon"},
		"timeout_ms":    1500,
		"record_matrix": false,
	})
	res, err := tool.Call(context.Background(), in, &actool.ToolContext{WorkingDir: runDir})
	if err != nil {
		t.Fatalf("authz_sweep: %v", err)
	}
	raw := res.Flatten()
	var got map[string]any
	_ = json.Unmarshal([]byte(raw), &got)
	if n := numAt(got, "request_errors"); n != 1 {
		t.Fatalf("request_errors = %v, want 1\n%s", n, raw)
	}
	if _, ok := got["errors"]; !ok {
		t.Fatalf("no errors reported:\n%s", raw)
	}
}

func TestAuthzSweepValidatesInput(t *testing.T) {
	base, runDir := dataProfileFixture(t)
	tsx := NewToolSet(&db.ExplorationStore{}, "worker-1")
	tsx.SetWorkBase(base)
	tool := tsx.authzSweep()
	for _, bad := range []map[string]any{
		{"urls": []string{"https://h/a"}},
		{"urls": []string{"https://h/a"}, "identities": []string{"anon"}, "baseline": "nobody"},
		{"identities": []string{"anon"}},
		{"urls": []string{"not-a-url"}, "identities": []string{"anon"}},
		{"from_artifact": "missing.jsonl", "identities": []string{"anon"}},
	} {
		in, _ := json.Marshal(bad)
		res, err := tool.Call(context.Background(), in, &actool.ToolContext{WorkingDir: runDir})
		if err != nil {
			t.Fatalf("call: %v", err)
		}
		if !res.IsError {
			t.Fatalf("accepted %v", bad)
		}
	}
}
