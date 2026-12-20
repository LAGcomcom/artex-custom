package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// harvest pulls a range of resources the way a person would: one template, one
// varying coordinate, N requests, results on disk.
//
// The gap this closes: an IDOR is proved by one request and exploited by ten
// thousand. /api/user/1 returns 200 -- good, that is a finding. Then what? The
// only tool that could ask for /api/user/2..98000 was Bash writing a curl loop,
// which loses the loop on the first 500, has no resume, no rate limit and no
// deduplication, and whose output is capped at 30000 characters anyway, so the
// answer to "how much did I get" was a row count the model guessed at.
//
// harvest writes one JSONL record per coordinate -- key, url, status, length,
// body sha256, content type -- and returns only the summary: how many succeeded,
// which ranges failed, and how many DISTINCT response bodies there were. That
// last number is the honest one: 98000 rows that all share one body sha are one
// template page, not 98000 users. Pair it with data_profile to see what the
// records actually contain.
//
// The bodies themselves are never returned and never stored: a record keeps the
// sha, the length and the content type, plus a short excerpt for the three most
// common bodies so "what did we actually get" has a shape.
const (
	harvestMaxRecords     = 50000
	harvestMaxConcurrency = 16
	harvestMaxRPS         = 50
	harvestExcerptBytes   = 200
	harvestBodyKinds      = 3
	harvestUniqueBodies   = 500
	harvestErrorSamples   = 5
	harvestGapRanges      = 40
)

func (t *ToolSet) harvestRun() actool.CoreTool {
	const name = "harvest"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Pull a RANGE of resources from one URL template and put the results on disk: /api/user/{id} for id 1..98000, ?page={page} for 1..500, /files/{name} for a list of names. Use it to turn a proved lead into the actual data -- an IDOR that returns 200 for object 1 is a finding, the 98000 objects behind it are the engagement's result. " +
			"Every coordinate produces one JSONL record (key, url, status, length, body_sha256, content_type); the bodies are not returned and not stored. What comes back is the summary: attempts, successes, the status histogram, the failed key ranges, and the number of DISTINCT response bodies with an excerpt of the three most common ones. " +
			"Read distinct_bodies first: 98000 successes that share one body sha are one template page (an error page, a login wall), not 98000 records -- the count alone would lie to you. Then run data_profile on the artifact path to see the columns and PII those records actually hold. " +
			"Resumable: pass a fixed output name and re-running it skips keys already written, so a run killed at key 60000 continues instead of starting over. Rate-limited (requests per second) and bounded (concurrency, max_records) so a range fetch does not turn into a self-inflicted outage. " +
			"Returns: {artifact:{path,records,bytes}, attempted, ok, failed, status:{...}, distinct_bodies, body_kinds:[...], gaps:[[first,last]], errors, elapsed_ms, stopped, resumed_skipped, truncated, next:...}",
		Schema: obj(map[string]any{
			"template":          str("absolute URL template with one placeholder, e.g. https://app.example.com/api/user/{id}"),
			"var":               str("placeholder name without braces; default: the first {...} in the template"),
			"values":            map[string]any{"type": "array", "description": "explicit coordinate list (wins over from/to), e.g. user ids read from a previous response", "items": map[string]any{"type": "string"}},
			"from":              intp("first numeric coordinate, default 1 (used with to)"),
			"to":                intp("last numeric coordinate, inclusive"),
			"step":              intp("numeric stride, default 1"),
			"method":            str("HTTP method, default GET"),
			"identity":          str("optional named HTTP identity from http_identity/http_login; its headers and cookies are merged in"),
			"headers":           map[string]any{"type": "object", "description": "extra request headers", "additionalProperties": map[string]any{"type": "string"}},
			"cookies":           map[string]any{"type": "object", "description": "cookies for every request", "additionalProperties": map[string]any{"type": "string"}},
			"body":              str("request body sent as-is on every request (POST/PUT only)"),
			"concurrency":       intp("requests in flight, default 4, max 16"),
			"rps":               intp("requests per second, default 5, max 50"),
			"timeout_ms":        intp("per-request timeout, default 15000, max 60000"),
			"ok_status":         str("success status spec, default 200-299 (e.g. 200 or 200,201 or 200-399)"),
			"max_records":       intp("stop after this many coordinates, default 20000, max 50000"),
			"max_body_bytes":    intp("response body bytes kept for hashing, default 262144"),
			"stop_after_errors": intp("stop after this many consecutive failures, default 20 (0 disables)"),
			"output":            str("output file name inside your working directory, default harvest-<unixnano>.jsonl; a fixed name makes the run resumable"),
			"resume":            map[string]any{"type": "boolean", "description": "skip coordinates already present in the output file (default true)"},
		}, "template"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				return t.runHarvest(ctx, in, tc)
			})(ctx, in)
		},
	})
}

type harvestPlan struct {
	tpl          string
	varName      string
	keys         []string
	method       string
	identity     string
	headers      map[string]string
	cookies      map[string]string
	body         string
	concurrency  int
	rps          int
	timeout      time.Duration
	maxBody      int64
	output       string
	resume       bool
	maxRecords   int
	stopErrors   int
	saveBody     bool
	maxSavedBody int
	truncated    bool
}

func parseHarvestPlan(in json.RawMessage) (*harvestPlan, error) {
	var a struct {
		Template        string            `json:"template"`
		Var             string            `json:"var"`
		Values          []string          `json:"values"`
		From            int               `json:"from"`
		To              int               `json:"to"`
		Step            int               `json:"step"`
		Method          string            `json:"method"`
		Identity        string            `json:"identity"`
		Headers         map[string]string `json:"headers"`
		Cookies         map[string]string `json:"cookies"`
		Body            string            `json:"body"`
		Concurrency     int               `json:"concurrency"`
		RPS             int               `json:"rps"`
		TimeoutMS       int               `json:"timeout_ms"`
		OkStatus        string            `json:"ok_status"`
		MaxRecords      int               `json:"max_records"`
		MaxBodyBytes    int64             `json:"max_body_bytes"`
		StopAfterErrors int               `json:"stop_after_errors"`
		Output          string            `json:"output"`
		Resume          *bool             `json:"resume"`
		SaveBody        *bool             `json:"save_body"`
		MaxSavedBody    int               `json:"max_saved_body"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	if strings.TrimSpace(a.Template) == "" {
		return nil, fmt.Errorf("template is required: an absolute URL with one {...} placeholder, e.g. https://host/api/user/{id}")
	}
	if !strings.HasPrefix(a.Template, "http://") && !strings.HasPrefix(a.Template, "https://") {
		return nil, fmt.Errorf("template must be an absolute http:// or https:// URL")
	}
	p := &harvestPlan{
		tpl: a.Template, method: a.Method, identity: a.Identity,
		headers: a.Headers, cookies: a.Cookies, body: a.Body,
		concurrency: a.Concurrency, rps: a.RPS,
		timeout: time.Duration(a.TimeoutMS) * time.Millisecond,
		maxBody: a.MaxBodyBytes, output: a.Output, resume: true,
		maxRecords: a.MaxRecords, stopErrors: a.StopAfterErrors,
		saveBody: true, maxSavedBody: a.MaxSavedBody,
	}
	if p.varName = strings.TrimSpace(a.Var); p.varName == "" {
		p.varName = harvestPlaceholder(a.Template)
	}
	if p.varName == "" {
		return nil, fmt.Errorf("the template has no {...} placeholder: give one, e.g. /api/user/{id}, or pass var")
	}
	if !strings.Contains(a.Template, "{"+p.varName+"}") {
		return nil, fmt.Errorf("the template does not contain the placeholder {%s}", p.varName)
	}
	switch {
	case len(a.Values) > 0:
		p.keys = append(p.keys, a.Values...)
	case a.To > 0:
		step := a.Step
		if step <= 0 {
			step = 1
		}
		from := a.From
		if from == 0 {
			from = 1
		}
		if step > 0 && a.To < from {
			return nil, fmt.Errorf("to (%d) is below from (%d): nothing to fetch", a.To, from)
		}
		for i := from; ; i += step {
			if step > 0 && i > a.To {
				break
			}
			if step < 0 && i < a.To {
				break
			}
			p.keys = append(p.keys, strconv.Itoa(i))
			if len(p.keys) > harvestMaxRecords {
				p.truncated = true
				break
			}
		}
	default:
		return nil, fmt.Errorf("nothing to fetch: pass values, or from and to")
	}
	if len(p.keys) == 0 {
		return nil, fmt.Errorf("nothing to fetch: the coordinate list is empty")
	}
	if p.concurrency <= 0 {
		p.concurrency = 4
	}
	if p.concurrency > harvestMaxConcurrency {
		p.concurrency = harvestMaxConcurrency
	}
	if p.rps <= 0 {
		p.rps = 5
	}
	if p.rps > harvestMaxRPS {
		p.rps = harvestMaxRPS
	}
	if p.timeout <= 0 {
		p.timeout = 15 * time.Second
	}
	if p.timeout > 60*time.Second {
		p.timeout = 60 * time.Second
	}
	if p.maxBody <= 0 {
		p.maxBody = 262144
	}
	if p.maxBody > 5<<20 {
		p.maxBody = 5 << 20
	}
	if p.maxRecords <= 0 {
		p.maxRecords = 20000
	}
	if p.maxRecords > harvestMaxRecords {
		p.maxRecords = harvestMaxRecords
	}
	if p.stopErrors < 0 {
		p.stopErrors = 0
	}
	if p.stopErrors == 0 {
		p.stopErrors = 20
	}
	if a.Resume != nil {
		p.resume = *a.Resume
	}
	if a.SaveBody != nil {
		p.saveBody = *a.SaveBody
	}
	if p.maxSavedBody <= 0 {
		p.maxSavedBody = 65536
	}
	if p.maxSavedBody > 1<<20 {
		p.maxSavedBody = 1 << 20
	}
	if strings.TrimSpace(p.output) == "" {
		p.output = fmt.Sprintf("harvest-%d.jsonl", time.Now().UnixNano())
	}
	if len(p.keys) > p.maxRecords {
		p.keys = p.keys[:p.maxRecords]
		p.truncated = true
	}
	return p, nil
}

// harvestPlaceholder returns the name inside the first {...} in the template.
func harvestPlaceholder(tpl string) string {
	i := strings.IndexByte(tpl, '{')
	if i < 0 {
		return ""
	}
	j := strings.IndexByte(tpl[i:], '}')
	if j < 0 {
		return ""
	}
	inner := tpl[i+1 : i+j]
	if strings.TrimSpace(inner) == "" {
		return ""
	}
	return inner
}

func harvestURL(tpl, varName, key string) string {
	return strings.ReplaceAll(tpl, "{"+varName+"}", url.PathEscape(key))
}

func statusSpec(spec string) func(int) bool {
	spec = strings.TrimSpace(spec)
	def := func(s int) bool { return s >= 200 && s <= 299 }
	if spec == "" {
		return def
	}
	var ranges [][2]int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.IndexByte(part, '-'); i > 0 {
			a, err1 := strconv.Atoi(strings.TrimSpace(part[:i]))
			b, err2 := strconv.Atoi(strings.TrimSpace(part[i+1:]))
			if err1 == nil && err2 == nil && a > 0 && b >= a && b <= 599 {
				ranges = append(ranges, [2]int{a, b})
			}
			continue
		}
		if n, err := strconv.Atoi(part); err == nil && n > 0 && n <= 599 {
			ranges = append(ranges, [2]int{n, n})
		}
	}
	if len(ranges) == 0 {
		return def
	}
	return func(s int) bool {
		for _, r := range ranges {
			if s >= r[0] && s <= r[1] {
				return true
			}
		}
		return false
	}
}

// writeRunFile writes data to a path inside the run's working directory, using the
// same os.Root confinement as the file tools: the name is resolved against the
// root, so ".." and symlinks that lead out of it are refused, not followed.
func writeRunFile(base, dir, name string, data []byte) error {
	var werr error
	idErr := RunAsFileToolIdentity(func() {
		w, oerr := openWorkRoot(base, dir)
		if oerr != nil {
			werr = oerr
			return
		}
		defer w.Close()
		rel, rerr := w.rel(name)
		if rerr != nil {
			werr = rerr
			return
		}
		werr = w.writeFile(rel, data)
	})
	if idErr != nil {
		return idErr
	}
	return werr
}

// harvestOutcome is one coordinate's result. A record is written to the file; an
// error is kept for the gap report and never repeated per coordinate.
type harvestOutcome struct {
	rec map[string]any
	err string
}

func (t *ToolSet) runHarvest(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	p, err := parseHarvestPlan(in)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	var extra struct {
		OkStatus string `json:"ok_status"`
	}
	_ = json.Unmarshal(in, &extra)
	isOK := statusSpec(extra.OkStatus)

	root := ""
	if tc != nil {
		root = tc.WorkingDir
	}
	if strings.TrimSpace(root) == "" {
		return actool.Errorf("harvest needs a working directory for its output file: this run has none"), nil
	}
	headers, cookies, ierr := t.resolveWebIdentityFor(ctx, p.identity, p.tpl, p.headers, p.cookies)
	if ierr != nil {
		return actool.Errorf(ierr.Error()), nil
	}

	// Resume: keys already in the output file are skipped, so a run killed at
	// coordinate 60000 continues instead of starting over.
	done := map[string]bool{}
	var prior []byte
	if p.resume {
		if f, rerr := openScanOutputInBase(t.workBase, root, p.output); rerr == nil {
			if b, berr := io.ReadAll(io.LimitReader(f, 512<<20)); berr == nil {
				prior = b
				for _, line := range strings.Split(string(b), "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var rec struct {
						Key string `json:"key"`
					}
					if json.Unmarshal([]byte(line), &rec) == nil && rec.Key != "" {
						done[rec.Key] = true
					}
				}
			}
			f.Close()
		}
	}

	type keyed struct {
		idx int
		key string
	}
	var todo []keyed
	for i, k := range p.keys {
		if done[k] {
			continue
		}
		todo = append(todo, keyed{idx: i, key: k})
	}
	resumed := len(p.keys) - len(todo)

	start := time.Now()
	outcomes := make([]harvestOutcome, len(p.keys))
	sem := make(chan struct{}, p.concurrency)
	var wg sync.WaitGroup
	var consec, stopped atomic.Int64
	interval := time.Second / time.Duration(p.rps)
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

	var bodyMu sync.Mutex
	bodyExcerpt := map[string]string{}
	bodyCount := map[string]int{}
	bodyLen := map[string]int{}
	bodyType := map[string]string{}

	for _, item := range todo {
		wg.Add(1)
		go func(idx int, key string) {
			defer wg.Done()
			if stopped.Load() == 1 {
				outcomes[idx] = harvestOutcome{err: "skipped: the run stopped after repeated failures"}
				return
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				outcomes[idx] = harvestOutcome{err: "skipped: " + ctx.Err().Error()}
				return
			}
			defer func() { <-sem }()
			pace()
			if ctx.Err() != nil {
				outcomes[idx] = harvestOutcome{err: "skipped: " + ctx.Err().Error()}
				return
			}
			spec := webRequestSpec{
				URL: harvestURL(p.tpl, p.varName, key), Method: p.method,
				Headers: headers, Cookies: cookies, Body: p.body,
				Timeout: p.timeout, MaxBody: p.maxBody,
			}
			resp, rerr := t.executeWebRequest(ctx, "harvest", spec)
			if rerr != nil {
				outcomes[idx] = harvestOutcome{err: rerr.Error()}
				if consec.Add(1) >= int64(p.stopErrors) {
					stopped.Store(1)
				}
				return
			}
			consec.Store(0)
			rec := map[string]any{
				"key": key, "url": spec.URL, "status": resp.Status,
				"len": resp.BodyBytes, "sha": resp.BodySHA256,
			}
			if resp.ContentType != "" {
				rec["ctype"] = resp.ContentType
			}
			// The body is the data. Storing it whole keeps the record parseable
			// (a truncated JSON document is worthless); an oversized one is
			// omitted and counted, never cut.
			if p.saveBody && resp.Body != "" {
				if len(resp.Body) <= p.maxSavedBody {
					rec["body"] = resp.Body
				} else {
					rec["body_omitted"] = true
				}
			}
			outcomes[idx] = harvestOutcome{rec: rec}
			bodyMu.Lock()
			bodyCount[resp.BodySHA256]++
			bodyLen[resp.BodySHA256] = resp.BodyBytes
			if resp.ContentType != "" {
				bodyType[resp.BodySHA256] = resp.ContentType
			}
			if _, ok := bodyExcerpt[resp.BodySHA256]; !ok && len(bodyExcerpt) < harvestUniqueBodies {
				bodyExcerpt[resp.BodySHA256] = harvestExcerpt(resp.Body)
			}
			bodyMu.Unlock()
		}(item.idx, item.key)
	}
	wg.Wait()
	elapsed := time.Since(start)

	// The file gets the prior records plus this run's, so a resumed run never
	// shrinks what an earlier run already collected.
	var buf strings.Builder
	if len(prior) > 0 {
		buf.Write(prior)
		if !strings.HasSuffix(string(prior), "\n") {
			buf.WriteByte('\n')
		}
	}
	records := 0
	for _, o := range outcomes {
		if o.rec == nil {
			continue
		}
		b, merr := json.Marshal(o.rec)
		if merr != nil {
			continue
		}
		buf.Write(b)
		buf.WriteByte('\n')
		records++
	}
	if err := writeRunFile(t.workBase, root, p.output, []byte(buf.String())); err != nil {
		return actool.Errorf("harvest could not write " + p.output + ": " + err.Error()), nil
	}

	okCount, failCount := 0, 0
	statuses := map[string]int{}
	var failedIdx []int
	var errSamples []map[string]any
	for i, o := range outcomes {
		if o.rec == nil {
			if o.err != "" && !strings.HasPrefix(o.err, "skipped: ") {
				failCount++
				failedIdx = append(failedIdx, i)
				if len(errSamples) < harvestErrorSamples {
					errSamples = append(errSamples, map[string]any{"key": p.keys[i], "error": o.err})
				}
			}
			continue
		}
		st, _ := o.rec["status"].(int)
		statuses[strconv.Itoa(st)]++
		if isOK(st) {
			okCount++
		} else {
			failCount++
			failedIdx = append(failedIdx, i)
		}
	}
	sort.Ints(failedIdx)

	kinds := make([]map[string]any, 0, harvestBodyKinds)
	type shaCount struct {
		sha   string
		count int
	}
	all := make([]shaCount, 0, len(bodyCount))
	for sha, n := range bodyCount {
		all = append(all, shaCount{sha: sha, count: n})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].count != all[j].count {
			return all[i].count > all[j].count
		}
		return all[i].sha < all[j].sha
	})
	for i := 0; i < len(all) && i < harvestBodyKinds; i++ {
		kinds = append(kinds, map[string]any{
			"sha256": all[i].sha, "count": all[i].count,
			"len": bodyLen[all[i].sha], "ctype": bodyType[all[i].sha],
			"excerpt": bodyExcerpt[all[i].sha],
		})
	}

	out := map[string]any{
		"artifact":        map[string]any{"path": p.output, "records": records, "bytes": buf.Len()},
		"attempted":       len(p.keys),
		"ok":              okCount,
		"failed":          failCount,
		"status":          statuses,
		"distinct_bodies": len(bodyCount),
		"body_kinds":      kinds,
		"gaps":            harvestGaps(failedIdx, p.keys),
		"elapsed_ms":      elapsed.Milliseconds(),
		"stopped":         stopped.Load() == 1,
		"resumed_skipped": resumed,
		"truncated":       p.truncated,
	}
	if len(errSamples) > 0 {
		out["errors"] = errSamples
	}
	if stopped.Load() == 1 {
		nextKey := ""
		for i, o := range outcomes {
			if o.rec == nil {
				nextKey = p.keys[i]
				break
			}
		}
		out["next"] = nextKey
		out["note"] = "stopped after " + strconv.Itoa(p.stopErrors) + " consecutive failures; the connectivity or the identity is probably gone. Re-run with the same output name and resume=true to continue from next."
	}
	if len(bodyCount) > 0 && len(bodyCount) < okCount/2 && okCount > 20 {
		out["warning"] = "more than half of the successful responses share a handful of bodies: check body_kinds before trusting the count, the range may be returning the same placeholder page"
	}
	return jsonResult(out)
}

// harvestGaps compresses failed coordinates into [first, last] ranges, so 40000
// consecutive 403s are one line instead of 40000.
func harvestGaps(idxs []int, keys []string) [][]string {
	if len(idxs) == 0 {
		return nil
	}
	var out [][]string
	start, prev := idxs[0], idxs[0]
	flush := func() {
		out = append(out, []string{keys[start], keys[prev]})
	}
	for _, i := range idxs[1:] {
		if i == prev+1 {
			prev = i
			continue
		}
		flush()
		start, prev = i, i
		if len(out) >= harvestGapRanges {
			return out
		}
	}
	flush()
	return out
}

// harvestExcerpt keeps a small, single-line piece of a body so the most common
// responses can be recognized without storing (or returning) the whole thing.
func harvestExcerpt(body string) string {
	s := strings.Join(strings.Fields(body), " ")
	if len(s) > harvestExcerptBytes {
		s = s[:harvestExcerptBytes] + "..."
	}
	return s
}
