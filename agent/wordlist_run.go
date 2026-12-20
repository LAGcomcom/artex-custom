package agent

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	wordlistRunMaxEntries     = 20000
	wordlistRunDefaultEntries = 2000
)

// wordlistRun is the deterministic discovery runner behind the discovery gate:
// it reads a real wordlist, issues real requests, and writes a JSONL artifact
// plus a manifest into the task workspace. record_coverage then verifies the
// run_id against that artifact instead of accepting a self-reported integer.
func (t *ToolSet) wordlistRun() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "wordlist_run",
		Description: "Run a real wordlist against an in-scope base URL and write a verifiable JSONL artifact into the task workspace. Returns run_id, entries_tested, wordlist_sha256, output_path and timestamps; record_coverage requires this run_id (or its artifact_path) — a hand-written wordlist string and entries_tested integer is not accepted.",
		Schema: obj(map[string]any{
			"wordlist":    str("path to a real wordlist: a file under the task workspace, /opt/wordlists/... or /app/skills/...; missing files are reported as a capability gap, never invented"),
			"target":      str("base URL to join each wordlist entry onto, e.g. https://app.example.com"),
			"method":      str("HTTP method, default GET"),
			"threads":     intp("concurrent requests (default 4, max 32)"),
			"rate":        intp("requests per second (default 20, max 200)"),
			"max_entries": intp("safety cap on entries read from the wordlist (default 2000, max 20000)"),
			"timeout_ms":  intp("per-request timeout in milliseconds (default 10000, max 60000)"),
		}, "wordlist", "target"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.runWordlist(ctx, in, tc)
		},
	})
}

type wordlistRunInput struct {
	Wordlist   string `json:"wordlist"`
	Target     string `json:"target"`
	Method     string `json:"method"`
	Threads    int    `json:"threads"`
	Rate       int    `json:"rate"`
	MaxEntries int    `json:"max_entries"`
	TimeoutMS  int    `json:"timeout_ms"`
}

type wordlistRunManifest struct {
	RunID          string    `json:"run_id"`
	TaskID         int64     `json:"task_id"`
	Worker         string    `json:"worker"`
	IntentID       int64     `json:"intent_id,omitempty"`
	Target         string    `json:"target"`
	Wordlist       string    `json:"wordlist"`
	WordlistSHA256 string    `json:"wordlist_sha256"`
	EntriesTested  int       `json:"entries_tested"`
	OutputPath     string    `json:"output_path"`
	OutputSHA256   string    `json:"output_sha256"`
	StartedAt      time.Time `json:"started_at"`
	FinishedAt     time.Time `json:"finished_at"`
}

func (t *ToolSet) runWordlist(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var p wordlistRunInput
	if err := json.Unmarshal(in, &p); err != nil {
		return actool.Errorf("invalid wordlist_run input: " + err.Error()), nil
	}
	if t.taskID <= 0 {
		return actool.Errorf("wordlist_run requires a task context"), nil
	}
	runDir := t.runDirFor(tc)
	if runDir == "" {
		return actool.Errorf("wordlist_run has no task workspace"), nil
	}
	wordlistPath, err := resolveWordlistPath(runDir, p.Wordlist)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	entries, _, err := readWordlist(wordlistPath, p.MaxEntries)
	if err != nil {
		return actool.Errorf("wordlist_run: " + err.Error()), nil
	}
	if len(entries) == 0 {
		return actool.Errorf(fmt.Sprintf("wordlist_run: %s contains no usable entries", wordlistPath)), nil
	}
	target, err := normalizeWordlistTarget(p.Target)
	if err != nil {
		return actool.Errorf("wordlist_run: " + err.Error()), nil
	}
	method := strings.ToUpper(strings.TrimSpace(p.Method))
	if method == "" {
		method = http.MethodGet
	}
	threads := p.Threads
	if threads <= 0 {
		threads = 4
	}
	if threads > 32 {
		threads = 32
	}
	rate := p.Rate
	if rate <= 0 {
		rate = 20
	}
	if rate > 200 {
		rate = 200
	}
	timeout := time.Duration(p.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if timeout > 60*time.Second {
		timeout = 60 * time.Second
	}
	runID := newWordlistRunID(t.taskID)
	outputRel := filepath.ToSlash(filepath.Join("wordlist-runs", runID+".jsonl"))
	started := time.Now().UTC()
	client, cerr := t.webToolClient(ctx, "wordlist_run")
	if cerr != nil {
		client = &http.Client{Timeout: timeout}
	} else {
		client.Timeout = timeout
	}
	lines := make([]wordlistResultLine, len(entries))
	var wg sync.WaitGroup
	sem := make(chan struct{}, threads)
	var tick <-chan time.Time
	var ticker *time.Ticker
	if rate > 0 {
		ticker = time.NewTicker(time.Second / time.Duration(rate))
		tick = ticker.C
		defer ticker.Stop()
	}
	for i, entry := range entries {
		if ctx.Err() != nil {
			break
		}
		if tick != nil {
			select {
			case <-tick:
			case <-ctx.Done():
			}
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, entry string) {
			defer wg.Done()
			defer func() { <-sem }()
			entry = strings.TrimSpace(entry)
			entry = strings.TrimPrefix(entry, "/")
			u := strings.TrimRight(target, "/") + "/" + entry
			req, rerr := http.NewRequestWithContext(ctx, method, u, nil)
			if rerr != nil {
				lines[i] = wordlistResultLine{Index: i, Path: "/" + entry, URL: u, Error: rerr.Error()}
				return
			}
			t0 := time.Now()
			resp, derr := client.Do(req)
			line := wordlistResultLine{Index: i, Path: "/" + entry, URL: u, DurationMS: time.Since(t0).Milliseconds()}
			if derr != nil {
				line.Error = derr.Error()
			} else {
				line.Status = resp.StatusCode
				n, _ := io.Copy(io.Discard, resp.Body)
				line.Bytes = int(n)
				resp.Body.Close()
			}
			lines[i] = line
		}(i, entry)
	}
	wg.Wait()
	finished := time.Now().UTC()
	var buf strings.Builder
	tested := 0
	for _, line := range lines {
		if line.URL == "" {
			continue
		}
		b, _ := json.Marshal(line)
		buf.Write(b)
		buf.WriteByte('\n')
		tested++
	}
	outSHA := sha256.Sum256([]byte(buf.String()))
	manifest := wordlistRunManifest{
		RunID:          runID,
		TaskID:         t.taskID,
		Worker:         t.worker,
		IntentID:       t.ownerNode,
		Target:         target,
		Wordlist:       wordlistPath,
		WordlistSHA256: wordlistSHA(wordlistPath),
		EntriesTested:  tested,
		OutputPath:     outputRel,
		OutputSHA256:   hex.EncodeToString(outSHA[:]),
		StartedAt:      started,
		FinishedAt:     finished,
	}
	manifestBytes, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.MkdirAll(filepath.Join(runDir, "wordlist-runs"), 0o755); err != nil {
		return actool.Errorf("wordlist_run: create artifact directory: " + err.Error()), nil
	}
	if err := writeRunFile(t.workBase, runDir, outputRel, []byte(buf.String())); err != nil {
		return actool.Errorf("wordlist_run: write artifact: " + err.Error()), nil
	}
	if err := writeRunFile(t.workBase, runDir, filepath.ToSlash(filepath.Join("wordlist-runs", runID+".json")), manifestBytes); err != nil {
		return actool.Errorf("wordlist_run: write manifest: " + err.Error()), nil
	}
	return jsonResult(map[string]any{
		"run_id":          runID,
		"entries_tested":  tested,
		"wordlist":        wordlistPath,
		"wordlist_sha256": manifest.WordlistSHA256,
		"target":          target,
		"output_path":     outputRel,
		"artifact_path":   outputRel,
		"output_sha256":   manifest.OutputSHA256,
		"started_at":      started.Format(time.RFC3339Nano),
		"finished_at":     finished.Format(time.RFC3339Nano),
		"status_counts":   statusCounts(lines),
		"note":            "Pass run_id (or artifact_path) to record_coverage.discovery_artifact.wordlist_run; do not retype counts.",
	})
}

func (t *ToolSet) runDirFor(tc *actool.ToolContext) string {
	if tc != nil && strings.TrimSpace(tc.WorkingDir) != "" {
		return tc.WorkingDir
	}
	if strings.TrimSpace(t.workBase) == "" || t.taskID <= 0 {
		return ""
	}
	leaf := "main"
	if t.ownerNode > 0 {
		leaf = "i" + strconv.FormatInt(t.ownerNode, 10)
	}
	return filepath.Join(t.workBase, "tasks", strconv.FormatInt(t.taskID, 10), leaf)
}

func resolveWordlistPath(runDir, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("wordlist_run: wordlist is required")
	}
	candidates := []string{}
	if filepath.IsAbs(raw) {
		candidates = append(candidates, raw)
	} else {
		candidates = append(candidates, filepath.Join(runDir, raw))
	}
	if strings.HasPrefix(raw, "/opt/wordlists/") || strings.HasPrefix(raw, "/app/skills/") {
		candidates = append(candidates, raw)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("wordlist_run: wordlist %q is not readable in this worker. Searched: %s. Do not invent a run; use an existing workspace wordlist, or record the missing wordlist as a needs_follow_up capability gap (native enumeration is the fallback).", raw, strings.Join(candidates, ", "))
}

func readWordlist(path string, max int) ([]string, int64, error) {
	if max <= 0 {
		max = wordlistRunDefaultEntries
	}
	if max > wordlistRunMaxEntries {
		max = wordlistRunMaxEntries
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("read wordlist %s: %w", path, err)
	}
	defer f.Close()
	var entries []string
	seen := map[string]bool{}
	var rawLen int64
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 64*1024), 1<<20)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		rawLen += int64(len(line)) + 1
		if line == "" || strings.HasPrefix(line, "#") || seen[line] {
			continue
		}
		seen[line] = true
		entries = append(entries, line)
		if len(entries) >= max {
			break
		}
	}
	if err := s.Err(); err != nil {
		return nil, 0, err
	}
	return entries, rawLen, nil
}

func normalizeWordlistTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("target must be an absolute http(s) URL, got %q", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("target must use http or https, got %q", u.Scheme)
	}
	return u.String(), nil
}

func newWordlistRunID(taskID int64) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return fmt.Sprintf("wl-%d-%d-%s", taskID, time.Now().UnixNano(), hex.EncodeToString(b))
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func wordlistSHA(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return sha256Hex(b)
}

func statusCounts(lines []wordlistResultLine) map[string]int {
	out := map[string]int{}
	for _, l := range lines {
		if l.Status > 0 {
			out[strconv.Itoa(l.Status)]++
		}
	}
	return out
}

// wordlistResultLine is one JSONL record of a real wordlist run.
type wordlistResultLine struct {
	Index      int    `json:"index"`
	Path       string `json:"path"`
	URL        string `json:"url"`
	Status     int    `json:"status,omitempty"`
	Bytes      int    `json:"bytes,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}
