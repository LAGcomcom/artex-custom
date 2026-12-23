package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

type urlHistoryInput struct {
	Domain    string `json:"domain"`
	Subs      bool   `json:"subs"`
	MaxURLs   int    `json:"max_urls"`
	TimeoutMS int    `json:"timeout_ms"`
}

var urlHistoryArchiveDomains = []string{
	"web.archive.org",
	"index.commoncrawl.org",
	"otx.alienvault.com",
	"urlscan.io",
}

var urlHistoryStaticExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".svg": true, ".ico": true, ".css": true, ".woff": true, ".woff2": true,
	".ttf": true, ".eot": true, ".mp4": true, ".webm": true, ".pdf": true,
}

func (t *ToolSet) urlHistory() actool.CoreTool {
	return writeTool("url_history",
		"Collect historical URLs for a domain through the worker's pinned gau binary. It queries Wayback, Common Crawl, OTX and URLScan, drops obvious static assets, deduplicates and writes a JSON artifact. Use it to feed param_discover or ffuf; a URL from an archive is a lead, not proof that the current host still serves it.",
		obj(map[string]any{
			"domain":     str("domain or URL, for example example.com"),
			"subs":       map[string]any{"type": "boolean", "description": "include subdomains (gau --subs)"},
			"max_urls":   intp("maximum URLs returned; default 2000, max 5000"),
			"timeout_ms": intp("gau command timeout; default 60000, max 300000"),
		}, "domain"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a urlHistoryInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			out, err := t.runURLHistory(ctx, a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return toolResult(out)
		})
}

func (t *ToolSet) runURLHistory(ctx context.Context, a urlHistoryInput) (toolEnvelope, error) {
	domain := strings.TrimSpace(a.Domain)
	if domain == "" {
		return toolEnvelope{}, fmt.Errorf("domain is required")
	}
	if u, err := url.Parse(domain); err == nil && u.Host != "" {
		domain = u.Host
	}
	maxURLs := a.MaxURLs
	if maxURLs <= 0 {
		maxURLs = 2000
	}
	if maxURLs > 5000 {
		maxURLs = 5000
	}
	timeoutMS := a.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = 60000
	}
	if timeoutMS > 300000 {
		timeoutMS = 300000
	}
	argv := []string{"gau", "--json", "--threads", "5", "--timeout", "30"}
	if a.Subs {
		argv = append(argv, "--subs")
	}
	argv = append(argv, domain)
	resp, err := ExecInSandboxWithScope(ctx, argv, "", timeoutMS, nil, urlHistoryArchiveDomains)
	if err != nil {
		return toolEnvelope{OK: false, Summary: "url_history could not run gau in the worker", Raw: err.Error()}, nil
	}
	if resp.ExitCode != 0 {
		return toolEnvelope{OK: false, Summary: fmt.Sprintf("gau exited %d", resp.ExitCode), Raw: strings.TrimSpace(resp.Stdout + "\n" + resp.Stderr)}, nil
	}
	urls := parseGauURLs(resp.Stdout, maxURLs)
	artifact := t.writeURLHistoryArtifact(urls)
	vars := map[string]string{}
	if len(urls) > 0 {
		vars["HISTORY_FIRST_URL"] = urls[0]
	}
	return toolEnvelope{
		OK: true, Summary: fmt.Sprintf("url_history found %d URL(s)", len(urls)),
		Vars:      vars,
		Data:      map[string]any{"urls": urls, "count": len(urls), "domain": domain},
		Artifacts: paramArtifacts(artifact),
		Raw:       "Historical URLs are candidates: re-check them against the current target before testing.",
	}, nil
}

func parseGauURLs(stdout string, max int) []string {
	seen := map[string]bool{}
	out := make([]string, 0, max)
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		raw := line
		var obj map[string]any
		if json.Unmarshal([]byte(line), &obj) == nil {
			if s, _ := obj["url"].(string); s != "" {
				raw = s
			}
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		if urlHistoryStaticExt[strings.ToLower(filepath.Ext(u.Path))] {
			continue
		}
		key := u.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
		if len(out) >= max {
			break
		}
	}
	return out
}

func (t *ToolSet) writeURLHistoryArtifact(urls []string) string {
	dir := t.runDirFor(nil)
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	dir = filepath.Join(dir, "url-history")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	path := filepath.Join(dir, fmt.Sprintf("url-history-%d.jsonl", time.Now().UnixNano()))
	var b strings.Builder
	for _, u := range urls {
		line, _ := json.Marshal(map[string]string{"url": u})
		b.Write(line)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		return ""
	}
	return path
}
