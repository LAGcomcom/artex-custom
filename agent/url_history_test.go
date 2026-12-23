package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

type urlHistoryRunner struct {
	req sandbox.ExecRequest
}

func (r *urlHistoryRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.req = req
	return sandbox.ExecResponse{
		ExitCode: 0,
		Stdout: strings.Join([]string{
			`{"url":"https://example.com/api/users?id=1"}`,
			`{"url":"https://example.com/static/app.js"}`,
			`{"url":"https://example.com/logo.png"}`,
			`{"url":"https://example.com/api/users?id=1"}`,
		}, "\n"),
	}, nil
}

func TestURLHistoryRunsGauWithArchiveScope(t *testing.T) {
	runner := &urlHistoryRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	defer SetSandboxExecutor(nil)
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "t1", TaskDir: t.TempDir(), ScopeDomains: []string{"example.com"}})

	out, err := NewToolSet(nil, "").runURLHistory(ctx, urlHistoryInput{Domain: "example.com", MaxURLs: 10})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !out.OK {
		t.Fatalf("out = %+v", out)
	}
	data := out.Data
	urls, _ := data["urls"].([]string)
	if len(urls) != 2 || strings.Contains(strings.Join(urls, ","), "logo.png") {
		t.Fatalf("urls = %#v", data["urls"])
	}
	if !containsString(runner.req.ScopeDomains, "web.archive.org") {
		t.Fatalf("scope = %#v", runner.req.ScopeDomains)
	}
	if !strings.Contains(strings.Join(runner.req.Argv, " "), "gau --json") {
		t.Fatalf("argv = %#v", runner.req.Argv)
	}
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func TestParseGauURLsHandlesPlainAndJSON(t *testing.T) {
	raw := fmt.Sprintf("%s\n%s\n%s", "https://a.example/x", `{"url":"https://b.example/y"}`, `{"url":"https://b.example/y"}`)
	urls := parseGauURLs(raw, 10)
	b, _ := json.Marshal(urls)
	if string(b) != `["https://a.example/x","https://b.example/y"]` {
		t.Fatalf("urls = %s", b)
	}
}
