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

func TestHarvestPlaceholderAndURL(t *testing.T) {
	cases := []struct{ tpl, want string }{
		{"https://h/api/user/{id}", "id"},
		{"https://h/api/{user}/orders", "user"},
		{"https://h/a?page={page}&size=20", "page"},
		{"https://h/none", ""},
		{"https://h/{unclosed", ""},
	}
	for _, c := range cases {
		if got := harvestPlaceholder(c.tpl); got != c.want {
			t.Fatalf("harvestPlaceholder(%q) = %q, want %q", c.tpl, got, c.want)
		}
	}
	if got := harvestURL("https://h/api/user/{id}", "id", "42"); got != "https://h/api/user/42" {
		t.Fatalf("harvestURL = %q", got)
	}
	// A key with a slash must not change the path structure.
	if got := harvestURL("https://h/f/{name}", "name", "a/b"); got != "https://h/f/a%2Fb" {
		t.Fatalf("harvestURL escaped = %q", got)
	}
}

func TestStatusSpec(t *testing.T) {
	ok := statusSpec("")
	for _, s := range []int{200, 204, 299} {
		if !ok(s) {
			t.Fatalf("default spec rejected %d", s)
		}
	}
	for _, s := range []int{100, 301, 404, 500} {
		if ok(s) {
			t.Fatalf("default spec accepted %d", s)
		}
	}
	mixed := statusSpec("200,204,301-302")
	for _, s := range []int{200, 204, 301, 302} {
		if !mixed(s) {
			t.Fatalf("spec 200,204,301-302 rejected %d", s)
		}
	}
	for _, s := range []int{201, 300, 303, 404} {
		if mixed(s) {
			t.Fatalf("spec 200,204,301-302 accepted %d", s)
		}
	}
}

func TestHarvestGapsCompresses(t *testing.T) {
	keys := []string{"1", "2", "3", "4", "5", "6", "7", "8"}
	got := harvestGaps([]int{1, 2, 3, 6}, keys)
	if len(got) != 2 {
		t.Fatalf("gaps = %v, want 2 ranges", got)
	}
	if got[0][0] != "2" || got[0][1] != "4" || got[1][0] != "7" || got[1][1] != "7" {
		t.Fatalf("gaps = %v, want [[2 4] [7 7]]", got)
	}
	if harvestGaps(nil, keys) != nil {
		t.Fatal("no failures must produce no gaps")
	}
}

func TestHarvestExcerpt(t *testing.T) {
	got := harvestExcerpt("  <html>\n  <title>  Not\nfound </title> </html> ")
	if strings.ContainsAny(got, "\n\r\t") {
		t.Fatalf("excerpt kept a line break: %q", got)
	}
	long := strings.Repeat("a", 500)
	if len(harvestExcerpt(long)) > harvestExcerptBytes+3 {
		t.Fatalf("excerpt is %d bytes, want it capped", len(harvestExcerpt(long)))
	}
}

func TestParseHarvestPlan(t *testing.T) {
	in := func(m map[string]any) json.RawMessage {
		b, _ := json.Marshal(m)
		return b
	}
	p, err := parseHarvestPlan(in(map[string]any{"template": "https://h/u/{id}", "from": 3, "to": 6}))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(p.keys) != 4 || p.keys[0] != "3" || p.keys[3] != "6" {
		t.Fatalf("keys = %v, want 3..6", p.keys)
	}
	if p.varName != "id" || p.concurrency != 4 || p.rps != 5 || !p.resume {
		t.Fatalf("defaults wrong: %+v", p)
	}
	if p.output == "" || !strings.HasSuffix(p.output, ".jsonl") {
		t.Fatalf("output = %q, want a default harvest-*.jsonl name", p.output)
	}

	// values win over from/to
	p, err = parseHarvestPlan(in(map[string]any{"template": "https://h/u/{id}", "values": []string{"a", "b"}, "from": 1, "to": 9}))
	if err != nil || len(p.keys) != 2 || p.keys[0] != "a" {
		t.Fatalf("values not used: %v %v", p.keys, err)
	}

	for _, bad := range []map[string]any{
		{"template": ""},
		{"template": "ftp://h/{id}", "from": 1, "to": 2},
		{"template": "https://h/no-placeholder", "from": 1, "to": 2},
		{"template": "https://h/u/{id}"},
		{"template": "https://h/u/{id}", "from": 9, "to": 3},
		{"template": "https://h/u/{other}", "var": "id", "from": 1, "to": 2},
	} {
		if _, err := parseHarvestPlan(in(bad)); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

// harvest over a real server: the bodies are counted and classified, the records
// go to the file, and the returned summary holds no body at all.
func TestHarvestCountsDistinctBodies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/user/")
		w.Header().Set("Content-Type", "application/json")
		if id == "3" {
			w.WriteHeader(403)
			fmt.Fprint(w, "{\"error\":\"forbidden\"}")
			return
		}
		fmt.Fprintf(w, "{\"id\":%s,\"email\":\"user%s@example.com\"}", id, id)
	}))
	defer srv.Close()

	base, runDir := dataProfileFixture(t)
	tsx := NewToolSet(&db.ExplorationStore{}, "worker-1")
	tsx.SetWorkBase(base)
	tool := tsx.harvestRun()
	in, _ := json.Marshal(map[string]any{
		"template": srv.URL + "/api/user/{id}", "from": 1, "to": 5,
		"rps": 50, "concurrency": 4, "output": "h.jsonl",
	})
	res, err := tool.Call(context.Background(), in, &actool.ToolContext{WorkingDir: runDir})
	if err != nil {
		t.Fatalf("harvest: %v", err)
	}
	if res.IsError {
		t.Fatalf("harvest refused: %s", res.Flatten())
	}
	raw := res.Flatten()
	var got map[string]any
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, raw)
	}
	if numAt(got, "attempted") != 5 || numAt(got, "ok") != 4 || numAt(got, "failed") != 1 {
		t.Fatalf("attempted/ok/failed = %v/%v/%v, want 5/4/1\n%s",
			numAt(got, "attempted"), numAt(got, "ok"), numAt(got, "failed"), raw)
	}
	if n := numAt(got, "distinct_bodies"); n != 5 {
		// 4 distinct 200 bodies + the 403 body
		t.Fatalf("distinct_bodies = %v, want 5\n%s", n, raw)
	}
	if p := strAt(got, "artifact", "path"); p != "h.jsonl" {
		t.Fatalf("artifact.path = %q", p)
	}
	gaps, _ := got["gaps"].([]any)
	if len(gaps) != 1 {
		t.Fatalf("gaps = %v, want one range for key 3\n%s", gaps, raw)
	}
	// The result must not carry a body: that is the whole point of the record format.
	if strings.Contains(raw, "user1@example.com") || strings.Contains(raw, "forbidden") && !strings.Contains(raw, "403") {
		t.Fatalf("harvest returned a body:\n%s", raw)
	}

	data, err := os.ReadFile(filepath.Join(runDir, "h.jsonl"))
	if err != nil {
		t.Fatalf("read artifact: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 5 {
		t.Fatalf("artifact has %d lines, want 5\n%s", len(lines), data)
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatalf("record is not JSON: %v\n%s", err, lines[0])
	}
	for _, k := range []string{"key", "url", "status", "len", "sha"} {
		if _, ok := rec[k]; !ok {
			t.Fatalf("record is missing %q: %v", k, rec)
		}
	}
}

// A second run with the same output name must not re-fetch what already landed.
func TestHarvestResumes(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	base, runDir := dataProfileFixture(t)
	tsx := NewToolSet(&db.ExplorationStore{}, "worker-1")
	tsx.SetWorkBase(base)
	tool := tsx.harvestRun()
	call := func() map[string]any {
		in, _ := json.Marshal(map[string]any{
			"template": srv.URL + "/p/{id}", "from": 1, "to": 3,
			"rps": 50, "concurrency": 2, "output": "r.jsonl",
		})
		res, err := tool.Call(context.Background(), in, &actool.ToolContext{WorkingDir: runDir})
		if err != nil || res.IsError {
			t.Fatalf("harvest: %v %s", err, res.Flatten())
		}
		var m map[string]any
		_ = json.Unmarshal([]byte(res.Flatten()), &m)
		return m
	}
	first := call()
	if numAt(first, "ok") != 3 || hits != 3 {
		t.Fatalf("first run: ok=%v hits=%d, want 3/3", numAt(first, "ok"), hits)
	}
	second := call()
	if numAt(second, "resumed_skipped") != 3 {
		t.Fatalf("second run skipped %v, want 3\n%s", numAt(second, "resumed_skipped"), mustJSON(second))
	}
	if numAt(second, "ok") != 0 || hits != 3 {
		t.Fatalf("second run re-fetched: ok=%v hits=%d, want 0/3", numAt(second, "ok"), hits)
	}
	data, _ := os.ReadFile(filepath.Join(runDir, "r.jsonl"))
	if n := len(strings.Split(strings.TrimSpace(string(data)), "\n")); n != 3 {
		t.Fatalf("resume lost records: %d lines, want 3\n%s", n, data)
	}
}

func callDataProfileWith(t *testing.T, base, runDir, path string, expand []string) (map[string]any, string) {
	t.Helper()
	tsx := NewToolSet(&db.ExplorationStore{}, "worker-1")
	tsx.SetWorkBase(base)
	tool := tsx.dataProfile()
	in, _ := json.Marshal(map[string]any{"path": path, "expand_json_columns": expand})
	res, err := tool.Call(context.Background(), in, &actool.ToolContext{WorkingDir: runDir})
	if err != nil || res.IsError {
		t.Fatalf("data_profile(%q): %v %s", path, err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, res.Flatten())
	}
	return out, res.Flatten()
}

// The two tools are meant to be used together: harvest writes the records, and
// data_profile says what those records are -- without either of them pulling a
// row into the model's context.
func TestHarvestOutputFeedsDataProfile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/u/")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, "{\"id\":%s}", id)
	}))
	defer srv.Close()

	base, runDir := dataProfileFixture(t)
	tsx := NewToolSet(&db.ExplorationStore{}, "worker-1")
	tsx.SetWorkBase(base)
	hc := &actool.ToolContext{WorkingDir: runDir}

	in, _ := json.Marshal(map[string]any{
		"template": srv.URL + "/u/{id}", "from": 1, "to": 6,
		"rps": 50, "concurrency": 3, "output": "hz.jsonl",
	})
	if res, err := tsx.harvestRun().Call(context.Background(), in, hc); err != nil || res.IsError {
		t.Fatalf("harvest: %v %s", err, res.Flatten())
	}

	got, raw := callDataProfile(t, base, runDir, "hz.jsonl")
	if n := numAt(got, "rows"); n != 6 {
		t.Fatalf("data_profile rows = %v, want 6 (one per harvested record)\n%s", n, raw)
	}
	// save_body adds the body column: the record now carries the data itself, not
	// only its shape.
	if n := numAt(got, "columns"); n != 7 {
		t.Fatalf("data_profile columns = %v, want 7 (key/url/status/len/sha/ctype/body)\n%s", n, raw)
	}
	bodyCol := columnBy(got, "body")
	if bodyCol == nil || strAt(bodyCol, "kind") != "json" {
		t.Fatalf("body column not profiled as json: %v\n%s", bodyCol, raw)
	}
	// expand_json_columns is what turns "98000 records" into "98000 emails".
	exp, eraw := callDataProfileWith(t, base, runDir, "hz.jsonl", []string{"body"})
	idCol := columnBy(exp, "body.id")
	if idCol == nil {
		t.Fatalf("body.id was not expanded out of the JSON body:\n%s", eraw)
	}
	if n := numAt(idCol, "distinct"); n != 6 {
		t.Fatalf("body.id distinct = %v, want 6", n)
	}
	urlCol := columnBy(got, "url")
	if urlCol == nil {
		t.Fatalf("no url column in the profile of a harvest artifact:\n%s", raw)
	}
	if n := numAt(urlCol, "distinct"); n != 6 {
		t.Fatalf("url distinct = %v, want 6", n)
	}
	statusCol := columnBy(got, "status")
	if statusCol == nil || strAt(statusCol, "kind") != "int" {
		t.Fatalf("status column not profiled as int: %v", statusCol)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
