package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

const (
	paramDiscoverDefaultParams = 800
	paramDiscoverMaxParams     = 2000
	paramDiscoverDefaultChunk  = 20
	paramDiscoverDefaultRate   = 5
	paramDiscoverDefaultThread = 4
	paramDiscoverMaxThreads    = 8
)

type paramDiscoverInput struct {
	URL          string            `json:"url"`
	Method       string            `json:"method"`
	Identity     string            `json:"identity"`
	Location     string            `json:"location"`
	Wordlist     string            `json:"wordlist"`
	Params       []string          `json:"params"`
	Headers      map[string]string `json:"headers"`
	Cookies      map[string]string `json:"cookies"`
	Body         string            `json:"body"`
	Value        string            `json:"value"`
	MaxParams    int               `json:"max_params"`
	ChunkSize    int               `json:"chunk_size"`
	Threads      int               `json:"threads"`
	Rate         int               `json:"rate"`
	TimeoutMS    int               `json:"timeout_ms"`
	MaxBodyBytes int64             `json:"max_body_bytes"`
}

type paramFingerprint struct {
	Status       int    `json:"status"`
	ContentType  string `json:"content_type,omitempty"`
	BodyBytes    int    `json:"body_bytes"`
	BodySHA256   string `json:"body_sha256"`
	LineCount    int    `json:"line_count"`
	PlainSHA256  string `json:"plain_sha256"`
	HeaderSHA256 string `json:"header_sha256"`
	Redirect     string `json:"redirect,omitempty"`
}

type paramHit struct {
	Name       string   `json:"name"`
	Confidence string   `json:"confidence"`
	Signals    []string `json:"signals"`
}

type paramDiscoverOutput struct {
	URL       string           `json:"url"`
	Method    string           `json:"method"`
	Location  string           `json:"location"`
	Unstable  bool             `json:"unstable,omitempty"`
	Tested    int              `json:"tested"`
	Requests  int              `json:"requests"`
	Params    []paramHit       `json:"params"`
	Baseline  paramFingerprint `json:"baseline"`
	Note      string           `json:"note"`
	Artifact  string           `json:"artifact,omitempty"`
	Truncated bool             `json:"truncated,omitempty"`
}

var paramHTMLTagRE = regexp.MustCompile(`(?is)<[^>]*>`)

func (t *ToolSet) paramDiscover() actool.CoreTool {
	return writeTool("param_discover",
		"Discover hidden HTTP parameters by comparing a baseline response with bounded chunks of candidate names (the Arjun approach, native Go). It tests query, form, JSON, header and cookie locations, compares status/headers/body shape/plain text, and confirms each candidate individually before returning it. Use it when a route works but the interesting parameter is unknown; a hit is a lead, not a finding. All requests use the same recording proxy, target gate and named identity as http_request.",
		obj(map[string]any{
			"url":            str("absolute http:// or https:// URL to probe"),
			"method":         str("HTTP method, default GET"),
			"identity":       str("optional named HTTP identity from http_identity/http_login"),
			"location":       map[string]any{"type": "string", "enum": []any{"query", "form", "json", "header", "cookie"}, "description": "where candidates are injected; default query"},
			"wordlist":       str("optional wordlist path; default /opt/wordlists/params.txt when params is empty"),
			"params":         map[string]any{"type": "array", "items": str("candidate parameter name"), "description": "inline candidates; takes precedence over wordlist"},
			"headers":        map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"cookies":        map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"body":           str("baseline form or JSON body; for JSON it must be an object"),
			"value":          str("baseline value for candidate parameters; default is a random marker"),
			"max_params":     intp("maximum candidates to test; default 800, max 2000"),
			"chunk_size":     intp("candidates per comparison request; default 20"),
			"threads":        intp("reserved concurrency hint; default 4, max 8"),
			"rate":           intp("requests per second; default 5"),
			"timeout_ms":     intp("per-request timeout; default 15000, max 60000"),
			"max_body_bytes": intp("maximum response body bytes per request; default 1048576"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a paramDiscoverInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			out, err := t.runParamDiscover(ctx, a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return toolResult(toolEnvelope{
				OK:      true,
				Summary: fmt.Sprintf("tested %d candidate parameter(s), found %d", out.Tested, len(out.Params)),
				Vars:    map[string]string{"PARAM_DISCOVERED": firstParamName(out.Params)},
				Data: map[string]any{
					"url": out.URL, "method": out.Method, "location": out.Location,
					"tested": out.Tested, "requests": out.Requests, "unstable": out.Unstable,
					"params": out.Params, "baseline": out.Baseline, "truncated": out.Truncated,
				},
				Artifacts: paramArtifacts(out.Artifact),
				Raw:       out.Note,
			})
		})
}

func firstParamName(hits []paramHit) string {
	if len(hits) == 0 {
		return ""
	}
	return hits[0].Name
}

func (t *ToolSet) runParamDiscover(ctx context.Context, a paramDiscoverInput) (*paramDiscoverOutput, error) {
	a.URL = strings.TrimSpace(a.URL)
	if a.URL == "" {
		return nil, fmt.Errorf("url is required")
	}
	a.Method = strings.ToUpper(strings.TrimSpace(a.Method))
	if a.Method == "" {
		a.Method = http.MethodGet
	}
	if a.Method != http.MethodGet && a.Method != http.MethodPost {
		return nil, fmt.Errorf("param_discover only allows GET or POST")
	}
	a.Location = strings.ToLower(strings.TrimSpace(a.Location))
	if a.Location == "" {
		a.Location = "query"
	}
	switch a.Location {
	case "query", "form", "json", "header", "cookie":
	default:
		return nil, fmt.Errorf("location must be query, form, json, header or cookie")
	}
	maxParams := a.MaxParams
	if maxParams <= 0 {
		maxParams = paramDiscoverDefaultParams
	}
	if maxParams > paramDiscoverMaxParams {
		maxParams = paramDiscoverMaxParams
	}
	chunk := a.ChunkSize
	if chunk <= 0 {
		chunk = paramDiscoverDefaultChunk
	}
	if chunk > 100 {
		chunk = 100
	}
	rate := a.Rate
	if rate <= 0 {
		rate = paramDiscoverDefaultRate
	}
	if rate > 50 {
		rate = 50
	}
	timeout := time.Duration(a.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = webToolDefaultTimeout
	}
	if timeout > webToolMaxTimeout {
		timeout = webToolMaxTimeout
	}
	maxBody := a.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = webToolDefaultMaxBody
	}
	if maxBody > webToolMaxBody {
		maxBody = webToolMaxBody
	}

	candidates, err := t.paramCandidates(a)
	if err != nil {
		return nil, err
	}
	if len(candidates) > maxParams {
		candidates = candidates[:maxParams]
	}
	headers, cookies, err := t.resolveWebIdentityFor(ctx, a.Identity, a.URL, a.Headers, a.Cookies)
	if err != nil {
		return nil, err
	}
	baseSpec := webRequestSpec{
		URL: a.URL, Method: a.Method, Headers: headers, Cookies: cookies,
		Body: a.Body, Timeout: timeout, MaxBody: maxBody,
	}
	baseline, err := t.executeWebRequest(ctx, "param_discover", baseSpec)
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	second, err := t.executeWebRequest(ctx, "param_discover", baseSpec)
	unstable := err != nil || paramFingerprintOf(baseline) != paramFingerprintOf(second)
	out := &paramDiscoverOutput{
		URL: a.URL, Method: a.Method, Location: a.Location,
		Baseline: paramFingerprintOf(baseline), Unstable: unstable,
		Note: "A hit means the response shape changed; confirm the parameter's effect and access-control impact before reporting it.",
	}
	requests := 2

	// Process chunks. A differing chunk is split to individual candidates so a
	// single noisy probe cannot turn a whole block into false positives.
	for start := 0; start < len(candidates); start += chunk {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		end := start + chunk
		if end > len(candidates) {
			end = len(candidates)
		}
		block := candidates[start:end]
		marker := paramMarker()
		spec, err := paramRequestSpec(baseSpec, a.Location, block, marker)
		if err != nil {
			return nil, err
		}
		resp, err := t.executeWebRequest(ctx, "param_discover", spec)
		requests++
		if err != nil {
			continue
		}
		if !paramDiffers(out.Baseline, paramFingerprintOf(resp)) && !paramReflects(resp.Body, marker) {
			continue
		}
		for _, name := range block {
			if err := sleepRate(ctx, rate); err != nil {
				return nil, err
			}
			one, err := paramRequestSpec(baseSpec, a.Location, []string{name}, marker)
			if err != nil {
				return nil, err
			}
			oneResp, err := t.executeWebRequest(ctx, "param_discover", one)
			requests++
			if err != nil {
				continue
			}
			// The marker must be the same one the response is checked for. The
			// response body is also the raw body; the request body is not.
			signals := paramSignals(out.Baseline, paramFingerprintOf(oneResp), oneResp.Body, oneResp.Body, marker)
			if len(signals) == 0 {
				continue
			}
			confidence := "medium"
			if hasParamSignal(signals, "status_changed") || hasParamSignal(signals, "reflection") {
				confidence = "high"
			}
			if unstable {
				confidence = "low"
			}
			out.Params = append(out.Params, paramHit{Name: name, Confidence: confidence, Signals: signals})
		}
		if requests >= 1200 {
			out.Truncated = true
			break
		}
	}
	out.Tested = len(candidates)
	out.Requests = requests
	out.Artifact = t.writeParamArtifact(out)
	return out, nil
}

func (t *ToolSet) paramCandidates(a paramDiscoverInput) ([]string, error) {
	raw := append([]string{}, a.Params...)
	if len(raw) == 0 && strings.TrimSpace(a.Wordlist) != "" {
		runDir := t.runDirFor(nil)
		path, err := resolveWordlistPath(runDir, a.Wordlist)
		if err != nil {
			return nil, err
		}
		entries, _, err := readWordlist(path, paramDiscoverMaxParams)
		if err != nil {
			return nil, err
		}
		raw = entries
	}
	if len(raw) == 0 {
		runDir := t.runDirFor(nil)
		path, err := resolveWordlistPath(runDir, "/opt/wordlists/params.txt")
		if err != nil {
			return nil, fmt.Errorf("param_discover needs params or a readable wordlist: %w", err)
		}
		entries, _, err := readWordlist(path, paramDiscoverMaxParams)
		if err != nil {
			return nil, err
		}
		raw = entries
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, name := range raw {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no usable candidate parameters")
	}
	return out, nil
}

func paramRequestSpec(base webRequestSpec, location string, names []string, marker string) (webRequestSpec, error) {
	spec := base
	switch location {
	case "query":
		u, err := url.Parse(spec.URL)
		if err != nil {
			return spec, err
		}
		q := u.Query()
		for _, name := range names {
			q.Set(name, marker)
		}
		u.RawQuery = q.Encode()
		spec.URL = u.String()
	case "form":
		values, err := url.ParseQuery(spec.Body)
		if err != nil {
			return spec, err
		}
		for _, name := range names {
			values.Set(name, marker)
		}
		spec.Body = values.Encode()
		spec.Headers = webToolMergeStringMap(spec.Headers, map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	case "json":
		var obj map[string]any
		if strings.TrimSpace(spec.Body) != "" {
			if err := json.Unmarshal([]byte(spec.Body), &obj); err != nil {
				return spec, fmt.Errorf("body must be a JSON object for location=json: %w", err)
			}
		}
		if obj == nil {
			obj = map[string]any{}
		}
		for _, name := range names {
			obj[name] = marker
		}
		b, err := json.Marshal(obj)
		if err != nil {
			return spec, err
		}
		spec.Body = string(b)
		spec.Headers = webToolMergeStringMap(spec.Headers, map[string]string{"Content-Type": "application/json"})
	case "header":
		for _, name := range names {
			spec.Headers = webToolMergeStringMap(spec.Headers, map[string]string{name: marker})
		}
	case "cookie":
		for _, name := range names {
			spec.Cookies = webToolMergeStringMap(spec.Cookies, map[string]string{name: marker})
		}
	default:
		return spec, fmt.Errorf("unknown location %q", location)
	}
	return spec, nil
}

func paramMarker() string {
	return fmt.Sprintf("artex_%d", time.Now().UnixNano()%1_000_000_000)
}

func paramFingerprintOf(r *webResponse) paramFingerprint {
	if r == nil {
		return paramFingerprint{}
	}
	return paramFingerprint{
		Status: r.Status, ContentType: r.ContentType, BodyBytes: r.BodyBytes,
		BodySHA256: r.BodySHA256, LineCount: strings.Count(r.Body, "\n") + 1,
		PlainSHA256:  paramSHA256([]byte(paramNormalizeText(r.Body))),
		HeaderSHA256: paramHeaderSHA256(r.Headers),
		Redirect:     strings.Join(r.Redirects, ","),
	}
}

func paramNormalizeText(s string) string {
	s = paramHTMLTagRE.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	return strings.Join(strings.Fields(s), " ")
}

func paramSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func paramHeaderSHA256(headers map[string]string) string {
	volatile := map[string]bool{"date": true, "age": true, "expires": true}
	values := make(map[string]string, len(headers))
	keys := make([]string, 0, len(headers))
	for k, v := range headers {
		lower := strings.ToLower(k)
		if volatile[lower] {
			continue
		}
		values[lower] = v
		keys = append(keys, lower)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(values[k])
		b.WriteByte('\n')
	}
	return paramSHA256([]byte(b.String()))
}

func paramDiffers(base, probe paramFingerprint) bool {
	if base.Status != probe.Status || base.ContentType != probe.ContentType ||
		base.BodySHA256 != probe.BodySHA256 || base.PlainSHA256 != probe.PlainSHA256 ||
		base.HeaderSHA256 != probe.HeaderSHA256 || base.Redirect != probe.Redirect {
		return true
	}
	delta := probe.BodyBytes - base.BodyBytes
	if delta < 0 {
		delta = -delta
	}
	return delta > maxInt(20, base.BodyBytes/5)
}

func paramReflects(body, marker string) bool {
	return strings.TrimSpace(marker) != "" && strings.Contains(body, marker)
}

func paramSignals(base, probe paramFingerprint, body, rawBody, marker string) []string {
	var out []string
	if base.Status != probe.Status {
		out = append(out, "status_changed")
	}
	if base.HeaderSHA256 != probe.HeaderSHA256 {
		out = append(out, "headers_changed")
	}
	if base.BodySHA256 != probe.BodySHA256 {
		out = append(out, "body_changed")
	}
	if base.PlainSHA256 != probe.PlainSHA256 {
		out = append(out, "plaintext_changed")
	}
	if base.LineCount != probe.LineCount {
		out = append(out, "line_count_changed")
	}
	if paramReflects(body, marker) || paramReflects(rawBody, marker) {
		out = append(out, "reflection")
	}
	return uniqueStrings(out)
}

func hasParamSignal(signals []string, want string) bool {
	for _, s := range signals {
		if s == want {
			return true
		}
	}
	return false
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func sleepRate(ctx context.Context, rate int) error {
	if rate <= 0 {
		return nil
	}
	t := time.NewTimer(time.Second / time.Duration(rate))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (t *ToolSet) writeParamArtifact(out *paramDiscoverOutput) string {
	dir := t.runDirFor(nil)
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	dir = filepath.Join(dir, "param-discover")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	path := filepath.Join(dir, fmt.Sprintf("param-discover-%d.json", time.Now().UnixNano()))
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return ""
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return ""
	}
	return path
}
