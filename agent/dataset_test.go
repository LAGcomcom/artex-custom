package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// dataProfileFixture lays out base/run-1 as the run's working directory, the way
// the server does (workBase is the data directory, WorkingDir the run below it).
func dataProfileFixture(t *testing.T) (base, runDir string) {
	t.Helper()
	base = t.TempDir()
	runDir = filepath.Join(base, "run-1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	return base, runDir
}

func at(m map[string]any, path ...string) any {
	var cur any = m
	for _, k := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

func numAt(m map[string]any, path ...string) float64 {
	f, _ := at(m, path...).(float64)
	return f
}

func strAt(m map[string]any, path ...string) string {
	s, _ := at(m, path...).(string)
	return s
}

func callDataProfile(t *testing.T, base, runDir, path string) (map[string]any, string) {
	t.Helper()
	tsx := NewToolSet(&db.ExplorationStore{}, "worker-1")
	tsx.SetWorkBase(base)
	tool := tsx.dataProfile()
	in, _ := json.Marshal(map[string]string{"path": path})
	res, err := tool.Call(context.Background(), in, &actool.ToolContext{WorkingDir: runDir})
	if err != nil {
		t.Fatalf("data_profile(%q): %v", path, err)
	}
	if res.IsError {
		t.Fatalf("data_profile(%q) refused: %s", path, res.Flatten())
	}
	raw := res.Flatten()
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("result is not JSON: %v\n%s", err, raw)
	}
	return out, raw
}

func columnBy(prof map[string]any, name string) map[string]any {
	cols, _ := prof["column"].([]any)
	for _, c := range cols {
		cm, ok := c.(map[string]any)
		if ok && strAt(cm, "name") == name {
			return cm
		}
	}
	return nil
}

// A dumped table is described, not copied: the row count, the per-column shape,
// and the PII/secret tallies come back, while the values themselves stay masked.
// This is the property that matters -- a profile is useful precisely because it
// does not put 120k rows of real user data into the transcript.
func TestDataProfileCSVDescribesWithoutCopying(t *testing.T) {
	base, runDir := dataProfileFixture(t)
	rows := strings.Join([]string{
		"id,email,phone,password,created_at",
		"1,alice@example.com,13800138000,$2y$10$abcdefghijklmnopqrstuv,2024-01-02 03:04:05",
		"2,bob@example.com,13900139000,$2y$10$abcdefghijklmnopqrstuv,2024-01-02 03:04:06",
		"3,carol@test.org,13700137000,$2y$10$abcdefghijklmnopqrstuv,2024-01-02 03:04:07",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(runDir, "dump.csv"), []byte(rows), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	got, raw := callDataProfile(t, base, runDir, "dump.csv")

	if n := numAt(got, "rows"); n != 3 {
		t.Fatalf("rows = %v, want 3", n)
	}
	if n := numAt(got, "columns"); n != 5 {
		t.Fatalf("columns = %v, want 5", n)
	}
	if f := strAt(got, "artifact", "format"); f != "csv" {
		t.Fatalf("format = %q, want csv", f)
	}
	if n := numAt(got, "pii", "email"); n != 3 {
		t.Fatalf("pii.email = %v, want 3\n%s", n, raw)
	}
	if n := numAt(got, "pii", "phone"); n != 3 {
		t.Fatalf("pii.phone = %v, want 3\n%s", n, raw)
	}
	if n := numAt(got, "secrets", "bcrypt"); n != 3 {
		t.Fatalf("secrets.bcrypt = %v, want 3\n%s", n, raw)
	}
	// The whole point: the values are described, never returned in the clear.
	for _, leak := range []string{"alice@example.com", "13800138000", "carol@test.org", "$2y$10$abcdefghijklmnopqrstuv"} {
		if strings.Contains(raw, leak) {
			t.Fatalf("the profile leaked %q into the result:\n%s", leak, raw)
		}
	}
	if !strings.Contains(raw, "al***@example.com") {
		t.Fatalf("masked email sample missing:\n%s", raw)
	}
	// The inferred kinds are what let a model decide "this is a real user table".
	kinds := map[string]string{}
	cols, _ := got["column"].([]any)
	for _, c := range cols {
		cm, ok := c.(map[string]any)
		if !ok {
			continue
		}
		kinds[strAt(cm, "name")] = strAt(cm, "kind")
	}
	if kinds["email"] != "email" || kinds["phone"] != "phone" || kinds["password"] != "bcrypt" {
		t.Fatalf("kinds = %v, want email/phone/bcrypt inferred", kinds)
	}
	if kinds["id"] != "int" || kinds["created_at"] != "datetime" {
		t.Fatalf("kinds = %v, want id int and created_at datetime", kinds)
	}
}

// A dump that repeats one template page is the leading explanation for "we have
// 98k rows", so the distinct count has to be exact and per column.
func TestDataProfileRepeatedTemplateShowsLowDistinct(t *testing.T) {
	base, runDir := dataProfileFixture(t)
	var b strings.Builder
	b.WriteString("title,status\n")
	for i := 0; i < 500; i++ {
		b.WriteString("403 Forbidden,denied\n")
	}
	if err := os.WriteFile(filepath.Join(runDir, "repeat.csv"), []byte(b.String()), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	got, raw := callDataProfile(t, base, runDir, "repeat.csv")
	if n := numAt(got, "rows"); n != 500 {
		t.Fatalf("rows = %v, want 500", n)
	}
	title := columnBy(got, "title")
	if title == nil {
		t.Fatalf("no title column:\n%s", raw)
	}
	if d := numAt(title, "distinct"); d != 1 {
		t.Fatalf("title distinct = %v, want 1: 500 identical rows must look identical", d)
	}
}

func TestDataProfileJSONL(t *testing.T) {
	base, runDir := dataProfileFixture(t)
	lines := "{\"user\":\"alice\",\"email\":\"alice@example.com\",\"age\":30}\n" +
		"{\"user\":\"bob\",\"email\":\"bob@example.com\",\"age\":\"41\"}\n"
	if err := os.WriteFile(filepath.Join(runDir, "out.jsonl"), []byte(lines), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, raw := callDataProfile(t, base, runDir, "out.jsonl")
	if f := strAt(got, "artifact", "format"); f != "jsonl" {
		t.Fatalf("format = %q, want jsonl", f)
	}
	if r, c := numAt(got, "rows"), numAt(got, "columns"); r != 2 || c != 3 {
		t.Fatalf("rows/columns = %v/%v, want 2/3\n%s", r, c, raw)
	}
	if n := numAt(got, "pii", "email"); n != 2 {
		t.Fatalf("pii.email = %v, want 2\n%s", n, raw)
	}
}

// The file is read through the same confinement as every other path-taking tool:
// a path outside the run directory is refused before anything is opened.
func TestDataProfileRefusesPathOutsideRunDir(t *testing.T) {
	base, runDir := dataProfileFixture(t)
	tsx := NewToolSet(&db.ExplorationStore{}, "worker-1")
	tsx.SetWorkBase(base)
	tool := tsx.dataProfile()
	for _, p := range []string{"../escape.csv", "/etc/passwd", filepath.Join(base, "outside.csv")} {
		in, _ := json.Marshal(map[string]string{"path": p})
		res, err := tool.Call(context.Background(), in, &actool.ToolContext{WorkingDir: runDir})
		if err != nil {
			t.Fatalf("data_profile(%q): %v", p, err)
		}
		if !res.IsError {
			t.Fatalf("data_profile(%q) was allowed; the path is outside the run directory", p)
		}
	}
}
