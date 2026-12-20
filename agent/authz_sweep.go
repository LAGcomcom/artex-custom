package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// authz_sweep replays a set of known endpoints under several identities and
// records the difference, so "what can this account reach" is a table and not a
// hand test of the three URLs someone remembered.
//
// The gap this closes: http_identity/http_login made a session reusable, and
// authz_diff compared TWO identities on ONE url -- correctly, by hand. Nothing
// walked the endpoints the engagement already discovered under each identity, so
// an access-control review covered whatever the model remembered to try. harvest
// produces the endpoint list (its records carry the url); this replays them.
//
// Every (url, identity) pair lands in the same task_authz_matrix the manual
// authz_matrix_record tool writes, so the report's identity x object table fills
// itself and authz_matrix still answers "which cells are untested".
//
// The bodies are never returned: a cell keeps the status, the length and the body
// sha256, which is enough to see "this identity got the same bytes as the owner"
// (a leak) versus "it got a 403" (correctly refused).
const (
	authzSweepMaxURLs      = 2000
	authzSweepMaxConcur    = 16
	authzSweepMaxRPS       = 50
	authzSweepMaxLeads     = 60
	authzSweepMaxErrSample = 5
)

func (t *ToolSet) authzSweep() actool.CoreTool {
	const name = "authz_sweep"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Replay known endpoints under several identities and record the access-control difference. Give the endpoint list directly (urls) or point at a harvest/data_profile JSONL (from_artifact) and it walks every url under each named identity, comparing each response with the baseline identity's. " +
			"Identities are the names you saved with http_identity/http_login; the literal anon (or an empty name) sends no credentials, and that is the baseline unless you pass baseline. " +
			"Each cell is written into the task's authorization matrix (same store as authz_matrix_record), so the identity x object table in the report fills itself instead of being retyped. " +
			"Verdicts: allowed (the other identity got the same bytes the baseline got -- a BOLA lead when it should not see them), different (2xx but different bytes, or the baseline was refused and this one was not -- a lead, not yet a finding), denied (401/403), unknown. " +
			"Only leads (allowed/different) come back in full; the matrix keeps every cell. Reproduce a lead with http_request/authz_diff before reporting it: a 200 that differs can be a public page or a per-user greeting. " +
			"Returns: {artifact:{path,cells}, urls, identities, baseline, tested, verdicts:{...}, leads:[...], matrix_written, matrix_errors, elapsed_ms}",
		Schema: obj(map[string]any{
			"urls":          map[string]any{"type": "array", "description": "absolute URLs to replay (wins over from_artifact)", "items": map[string]any{"type": "string"}},
			"from_artifact": str("path to a JSONL in your working directory whose records carry a url field (a harvest_*.jsonl output); every distinct url is replayed"),
			"identities":    map[string]any{"type": "array", "description": "identity names to replay as (http_identity names; anon or empty = no credentials). The first one is the baseline unless baseline is set", "items": map[string]any{"type": "string"}},
			"baseline":      str("identity whose response is the reference (default: the first of identities)"),
			"method":        str("HTTP method, default GET"),
			"headers":       map[string]any{"type": "object", "description": "extra headers added to every request", "additionalProperties": map[string]any{"type": "string"}},
			"cookies":       map[string]any{"type": "object", "description": "extra cookies added to every request", "additionalProperties": map[string]any{"type": "string"}},
			"body":          str("request body sent as-is on every request"),
			"concurrency":   intp("requests in flight, default 4, max 16"),
			"rps":           intp("requests per second, default 5, max 50"),
			"timeout_ms":    intp("per-request timeout, default 15000"),
			"max_urls":      intp("cap on the endpoint list, default 500, max 2000"),
			"record_matrix": map[string]any{"type": "boolean", "description": "write every cell into the task's authorization matrix (default true)"},
			"output":        str("output file name inside your working directory, default authz-<unixnano>.jsonl"),
		}, "identities"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				return t.runAuthzSweep(ctx, in, tc)
			})(ctx, in)
		},
	})
}

type authzSweepInput struct {
	URLs         []string          `json:"urls"`
	FromArtifact string            `json:"from_artifact"`
	Identities   []string          `json:"identities"`
	Baseline     string            `json:"baseline"`
	Method       string            `json:"method"`
	Headers      map[string]string `json:"headers"`
	Cookies      map[string]string `json:"cookies"`
	Body         string            `json:"body"`
	Concurrency  int               `json:"concurrency"`
	RPS          int               `json:"rps"`
	TimeoutMS    int               `json:"timeout_ms"`
	MaxURLs      int               `json:"max_urls"`
	RecordMatrix *bool             `json:"record_matrix"`
	Output       string            `json:"output"`
}

// authzCell is one (url, identity) response, stripped to what a difference needs.
type authzCell struct {
	URL      string
	Identity string
	Status   int
	Length   int
	SHA      string
	Err      string
}

func authzSweepVerdict(base, other authzCell) string {
	if other.Err != "" {
		return "unknown"
	}
	if authzRefused(other.Status) {
		return "denied"
	}
	if base.Err != "" {
		if authzOK(other.Status) {
			return "different"
		}
		return "unknown"
	}
	baseOK, otherOK := authzOK(base.Status), authzOK(other.Status)
	switch {
	case !baseOK && otherOK:
		// the baseline could not read it and this identity could: worth looking at
		return "different"
	case baseOK && otherOK:
		if base.SHA != "" && base.SHA == other.SHA {
			return "allowed"
		}
		return "different"
	case !baseOK && !otherOK:
		return "unknown"
	}
	return "denied"
}

func authzOK(status int) bool      { return status >= 200 && status < 300 }
func authzRefused(status int) bool { return status == 401 || status == 403 }

// authzSweepSkipReason is the cell error recorded when an identity cannot be
// sent to a URL (for example a cross-origin URL for an identity bound to one
// origin). The sweep does not issue the request for that cell.
func authzSweepSkipReason(err error) string {
	if err == nil {
		return ""
	}
	return "skipped: " + err.Error()
}

func (t *ToolSet) runAuthzSweep(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var a authzSweepInput
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	if len(a.Identities) == 0 {
		return actool.Errorf("identities is required: at least one identity name (use \"anon\" for no credentials)"), nil
	}
	root := ""
	if tc != nil {
		root = tc.WorkingDir
	}
	if strings.TrimSpace(root) == "" {
		return actool.Errorf("authz_sweep needs a working directory for its output file: this run has none"), nil
	}

	maxURLs := a.MaxURLs
	if maxURLs <= 0 {
		maxURLs = 500
	}
	if maxURLs > authzSweepMaxURLs {
		maxURLs = authzSweepMaxURLs
	}

	urls := a.URLs
	if len(urls) == 0 {
		if strings.TrimSpace(a.FromArtifact) == "" {
			return actool.Errorf("nothing to replay: pass urls, or from_artifact pointing at a harvest output"), nil
		}
		f, err := openScanOutputInBase(t.workBase, root, a.FromArtifact)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		defer f.Close()
		got, err := authzURLsFromJSONL(io.LimitReader(f, 512<<20), maxURLs)
		if err != nil {
			return actool.Errorf("could not read " + a.FromArtifact + ": " + err.Error()), nil
		}
		urls = got
	}
	seen := map[string]bool{}
	clean := make([]string, 0, len(urls))
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] {
			continue
		}
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			continue
		}
		seen[u] = true
		clean = append(clean, u)
		if len(clean) >= maxURLs {
			break
		}
	}
	if len(clean) == 0 {
		return actool.Errorf("nothing to replay: no absolute http(s) URL was found"), nil
	}

	baseline := strings.TrimSpace(a.Baseline)
	if baseline == "" {
		baseline = a.Identities[0]
	}
	found := false
	for _, id := range a.Identities {
		if id == baseline {
			found = true
		}
	}
	if !found {
		return actool.Errorf("baseline " + baseline + " is not in identities"), nil
	}

	concurrency := a.Concurrency
	if concurrency <= 0 {
		concurrency = 4
	}
	if concurrency > authzSweepMaxConcur {
		concurrency = authzSweepMaxConcur
	}
	rps := a.RPS
	if rps <= 0 {
		rps = 5
	}
	if rps > authzSweepMaxRPS {
		rps = authzSweepMaxRPS
	}
	timeout := time.Duration(a.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if timeout > 60*time.Second {
		timeout = 60 * time.Second
	}
	output := strings.TrimSpace(a.Output)
	if output == "" {
		output = fmt.Sprintf("authz-%d.jsonl", time.Now().UnixNano())
	}
	recordMatrix := a.RecordMatrix == nil || *a.RecordMatrix

	// Resolve each identity against each URL's own origin: an identity pinned to
	// one site must never be applied to a URL from another. A binding mismatch is
	// recorded as a skipped cell and that request is not sent.
	type task struct {
		url      string
		identity string
		headers  map[string]string
		cookies  map[string]string
		skip     string
	}
	tasks := make([]task, 0, len(clean)*len(a.Identities))
	for _, u := range clean {
		for _, id := range a.Identities {
			if id == "anon" || strings.TrimSpace(id) == "" {
				tasks = append(tasks, task{url: u, identity: id, headers: a.Headers, cookies: a.Cookies})
				continue
			}
			h, c, ierr := t.resolveWebIdentityFor(ctx, id, u, a.Headers, a.Cookies)
			if ierr != nil {
				tasks = append(tasks, task{url: u, identity: id, skip: authzSweepSkipReason(ierr)})
				continue
			}
			tasks = append(tasks, task{url: u, identity: id, headers: h, cookies: c})
		}
	}

	start := time.Now()
	cells := make([]authzCell, len(tasks))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var failures atomic.Int64
	interval := time.Second / time.Duration(rps)
	var paceMu sync.Mutex
	nextAt := time.Now()
	pace := func() {
		paceMu.Lock()
		now := time.Now()
		if nextAt.Before(now) {
			nextAt = now
		}
		at := nextAt
		nextAt = nextAt.Add(interval)
		paceMu.Unlock()
		if d := at.Sub(now); d > 0 {
			tm := time.NewTimer(d)
			defer tm.Stop()
			select {
			case <-tm.C:
			case <-ctx.Done():
			}
		}
	}

	for i, tk := range tasks {
		wg.Add(1)
		go func(idx int, tk task) {
			defer wg.Done()
			u, id := tk.url, tk.identity
			if tk.skip != "" {
				cells[idx] = authzCell{URL: u, Identity: id, Err: tk.skip}
				return
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				cells[idx] = authzCell{URL: u, Identity: id, Err: "skipped: " + ctx.Err().Error()}
				return
			}
			defer func() { <-sem }()
			pace()
			if ctx.Err() != nil {
				cells[idx] = authzCell{URL: u, Identity: id, Err: "skipped: " + ctx.Err().Error()}
				return
			}
			spec := webRequestSpec{
				URL: u, Method: a.Method, Headers: tk.headers, Cookies: tk.cookies,
				Body: a.Body, Timeout: timeout,
			}
			resp, rerr := t.executeWebRequest(ctx, "authz_sweep", spec)
			if rerr != nil {
				failures.Add(1)
				cells[idx] = authzCell{URL: u, Identity: id, Err: rerr.Error()}
				return
			}
			cells[idx] = authzCell{
				URL: u, Identity: id, Status: resp.Status,
				Length: resp.BodyBytes, SHA: resp.BodySHA256,
			}
		}(i, tk)
	}
	wg.Wait()
	elapsed := time.Since(start)

	byURL := map[string]map[string]authzCell{}
	for _, c := range cells {
		m, ok := byURL[c.URL]
		if !ok {
			m = map[string]authzCell{}
			byURL[c.URL] = m
		}
		m[c.Identity] = c
	}

	verdicts := map[string]int{}
	leads := make([]map[string]any, 0, authzSweepMaxLeads)
	var errSamples []map[string]any
	method := a.Method
	if strings.TrimSpace(method) == "" {
		method = "GET"
	}

	type matrixCell struct {
		in db.TaskAuthzInput
	}
	var matrix []matrixCell
	for _, u := range clean {
		m := byURL[u]
		base := m[baseline]
		for _, id := range a.Identities {
			c := m[id]
			if c.URL == "" {
				c = authzCell{URL: u, Identity: id, Err: "not tested"}
			}
			if id == baseline {
				// The baseline cell is the reference; record what it got without a
				// verdict, so the matrix shows it was exercised.
				matrix = append(matrix, matrixCell{in: db.TaskAuthzInput{
					Identity: id, Method: method, URL: u, Status: c.Status,
					Verdict: "unknown", BaselineIdentity: baseline,
					Notes: "baseline reference for the sweep",
				}})
				continue
			}
			v := authzSweepVerdict(base, c)
			verdicts[v]++
			matrix = append(matrix, matrixCell{in: db.TaskAuthzInput{
				Identity: id, Method: method, URL: u, Status: c.Status,
				Verdict: v, BaselineIdentity: baseline,
				Notes: "authz_sweep",
			}})
			if v == "denied" || v == "unknown" {
				continue
			}
			if len(leads) < authzSweepMaxLeads {
				lead := map[string]any{
					"url": u, "identity": id, "verdict": v,
					"status": c.Status, "len": c.Length,
					"baseline": baseline, "baseline_status": base.Status, "baseline_len": base.Length,
				}
				if base.SHA != "" && c.SHA == base.SHA {
					lead["same_body"] = true
				}
				leads = append(leads, lead)
			}
		}
	}
	for _, c := range cells {
		if c.Err == "" || strings.HasPrefix(c.Err, "skipped: ") {
			continue
		}
		if len(errSamples) < authzSweepMaxErrSample {
			errSamples = append(errSamples, map[string]any{
				"url": c.URL, "identity": c.Identity, "error": c.Err,
			})
		}
	}

	// Write the full matrix to disk (bodies excluded), so the artifact and the
	// table always agree.
	var buf strings.Builder
	for _, c := range cells {
		rec := map[string]any{
			"url": c.URL, "identity": c.Identity,
			"status": c.Status, "len": c.Length, "sha": c.SHA,
		}
		if c.Err != "" {
			rec["error"] = c.Err
		}
		b, merr := json.Marshal(rec)
		if merr != nil {
			continue
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if err := writeRunFile(t.workBase, root, output, []byte(buf.String())); err != nil {
		return actool.Errorf("authz_sweep could not write " + output + ": " + err.Error()), nil
	}

	matrixWritten, matrixErrors := 0, 0
	if recordMatrix {
		taskID, err := t.campaignTaskID()
		if err != nil {
			matrixErrors = len(matrix)
		} else {
			store := t.ts.AuthzMatrix(taskID)
			for _, mc := range matrix {
				if _, rerr := store.Record(ctx, mc.in); rerr != nil {
					matrixErrors++
					continue
				}
				matrixWritten++
			}
		}
	}

	skipped := 0
	for _, c := range cells {
		if strings.HasPrefix(c.Err, "skipped: ") {
			skipped++
		}
	}

	out := map[string]any{
		"artifact":       map[string]any{"path": output, "cells": len(cells), "bytes": buf.Len()},
		"urls":           len(clean),
		"identities":     a.Identities,
		"baseline":       baseline,
		"tested":         len(cells),
		"skipped":        skipped,
		"verdicts":       verdicts,
		"matrix_written": matrixWritten,
		"matrix_errors":  matrixErrors,
		"elapsed_ms":     elapsed.Milliseconds(),
		"request_errors": failures.Load(),
	}
	if len(leads) > 0 {
		out["leads"] = leads
	}
	if len(errSamples) > 0 {
		out["errors"] = errSamples
	}
	if matrixErrors > 0 && recordMatrix {
		out["matrix_note"] = "the cells could not all be written to the authorization matrix; the artifact file still holds every cell"
	}
	if len(leads) == 0 {
		if skipped >= len(cells) && len(cells) > 0 {
			out["note"] = "every cell was skipped before it was sent: check each identity's base_url binding against these URLs"
		} else {
			out["note"] = "no identity reached what the baseline reached: either the endpoints are properly authorized or every request failed (check request_errors and errors)"
		}
	}
	return jsonResult(out)
}

// authzURLsFromJSONL pulls the distinct url field out of a harvest artifact.
func authzURLsFromJSONL(r io.Reader, max int) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec struct {
			URL string `json:"url"`
		}
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		u := strings.TrimSpace(rec.URL)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
		if len(out) >= max {
			break
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i] < out[j] })
	return out, sc.Err()
}

var _ = http.MethodGet
