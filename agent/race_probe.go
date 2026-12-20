package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// race_probe is a bounded burst primitive, not a load generator: the same
// request is fired N times at once through the recording proxy and target gate,
// then the responses are compared. A differing response is a lead; a race
// condition still needs a semantic invariant (balance, stock, coupon quota)
// that changes beyond what the business rule allows.
const (
	raceProbeDefaultCount = 10
	raceProbeMaxCount     = 50
	raceProbeMaxFields    = 60
)

type raceAttempt struct {
	Index       int               `json:"index"`
	Status      int               `json:"status"`
	BodyBytes   int               `json:"body_bytes"`
	BodySHA256  string            `json:"body_sha256,omitempty"`
	DurationMS  int64             `json:"duration_ms"`
	BodyPreview string            `json:"body_preview,omitempty"`
	Error       string            `json:"error,omitempty"`
	Fields      map[string]string `json:"-"`
	Body        string            `json:"-"`
}

type racePattern struct {
	Status      int
	BodySHA256  string
	Count       int
	BodyPreview string
}

func (t *ToolSet) raceProbe() actool.CoreTool {
	return writeTool("race_probe",
		"Fire the same HTTP request N times at once through the recording proxy and target gate, then compare the responses. Built for race conditions (coupon redemption, balance transfer, stock decrement, one-time action): every attempt has the same method, headers, cookies, body and identity, and only the burst timing differs. Returns per-attempt status/length/hash/duration, response patterns, JSON leaf fields that vary, and an optional success-marker count. A varying field, a hash difference or an extra success is a lead, not proof: timestamps and CSRF tokens also vary, and a real race needs a semantic invariant (balance/stock/quota) that moved beyond the allowed limit.",
		obj(map[string]any{
			"url":              str("absolute http:// or https:// URL of the state-changing endpoint"),
			"method":           str("HTTP method, default POST"),
			"identity":         str("optional named HTTP identity from http_identity/http_login; its headers and cookies are merged in"),
			"headers":          map[string]any{"type": "object", "description": "request headers common to every attempt", "additionalProperties": map[string]any{"type": "string"}},
			"cookies":          map[string]any{"type": "object", "description": "cookies common to every attempt", "additionalProperties": map[string]any{"type": "string"}},
			"body":             str("request body, sent as-is on every attempt"),
			"count":            intp("number of concurrent attempts; default 10, max 50"),
			"concurrency":      intp("maximum attempts in flight; default equals count, max 50"),
			"success_contains": str("optional literal that marks a successful business response (e.g. \"redeemed\" or \"success\":true); used to count successes"),
			"max_success":      intp("maximum number of successes the business rule allows; default 1; only used with success_contains"),
			"ignore_fields":    map[string]any{"type": "array", "description": "JSON leaf paths to ignore when looking for varying fields (exact path, or a prefix ending in *), e.g. data.csrf_token or meta.*", "items": map[string]any{"type": "string"}},
			"follow_redirects": map[string]any{"type": "boolean", "description": "follow 3xx through the target gate (default false)"},
			"timeout_ms":       intp("per-attempt timeout in milliseconds; default 15000, max 60000"),
			"max_body_bytes":   intp("maximum response body bytes per attempt; default 1048576, max 5242880"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL             string            `json:"url"`
				Method          string            `json:"method"`
				Identity        string            `json:"identity"`
				Headers         map[string]string `json:"headers"`
				Cookies         map[string]string `json:"cookies"`
				Body            string            `json:"body"`
				Count           int               `json:"count"`
				Concurrency     int               `json:"concurrency"`
				SuccessContains string            `json:"success_contains"`
				MaxSuccess      int               `json:"max_success"`
				IgnoreFields    []string          `json:"ignore_fields"`
				FollowRedirects bool              `json:"follow_redirects"`
				TimeoutMS       int               `json:"timeout_ms"`
				MaxBodyBytes    int64             `json:"max_body_bytes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("url is required"), nil
			}
			count := a.Count
			if count <= 0 {
				count = raceProbeDefaultCount
			}
			if count > raceProbeMaxCount {
				count = raceProbeMaxCount
			}
			concurrency := a.Concurrency
			if concurrency <= 0 || concurrency > count {
				concurrency = count
			}
			maxSuccess := a.MaxSuccess
			if maxSuccess <= 0 {
				maxSuccess = 1
			}
			headers, cookies, ierr := t.resolveWebIdentityFor(ctx, a.Identity, a.URL, a.Headers, a.Cookies)
			if ierr != nil {
				return actool.Errorf(ierr.Error()), nil
			}
			spec := webRequestSpec{
				URL: a.URL, Method: a.Method, Headers: headers, Cookies: cookies, Body: a.Body,
				FollowRedirects: a.FollowRedirects, Timeout: time.Duration(a.TimeoutMS) * time.Millisecond, MaxBody: a.MaxBodyBytes,
			}
			attempts := make([]raceAttempt, count)
			start := make(chan struct{})
			sem := make(chan struct{}, concurrency)
			var wg sync.WaitGroup
			for i := 0; i < count; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					select {
					case <-start:
					case <-ctx.Done():
						attempts[idx] = raceAttempt{Index: idx + 1, Error: ctx.Err().Error()}
						return
					}
					select {
					case sem <- struct{}{}:
					case <-ctx.Done():
						attempts[idx] = raceAttempt{Index: idx + 1, Error: ctx.Err().Error()}
						return
					}
					defer func() { <-sem }()
					resp, err := t.executeWebRequest(ctx, "race_probe", spec)
					if err != nil {
						attempts[idx] = raceAttempt{Index: idx + 1, Error: err.Error()}
						return
					}
					attempts[idx] = raceAttempt{
						Index: idx + 1, Status: resp.Status, BodyBytes: resp.BodyBytes, BodySHA256: resp.BodySHA256,
						DurationMS: resp.DurationMS, BodyPreview: webToolPreview(resp.Body, 300),
						Fields: raceProbeJSONFields([]byte(resp.Body)), Body: resp.Body,
					}
				}(i)
			}
			close(start)
			wg.Wait()

			successCount := 0
			statusCounts := map[int]int{}
			patternMap := map[string]*racePattern{}
			jsonAttempts := make([]raceAttempt, 0, count)
			completed := 0
			for i := range attempts {
				att := &attempts[i]
				if att.Error != "" {
					continue
				}
				completed++
				statusCounts[att.Status]++
				key := fmt.Sprintf("%d|%s", att.Status, att.BodySHA256)
				if p := patternMap[key]; p != nil {
					p.Count++
				} else {
					patternMap[key] = &racePattern{Status: att.Status, BodySHA256: att.BodySHA256, Count: 1, BodyPreview: att.BodyPreview}
				}
				if len(att.Fields) > 0 {
					jsonAttempts = append(jsonAttempts, *att)
				}
				if a.SuccessContains != "" && strings.Contains(att.Body, a.SuccessContains) {
					successCount++
				}
			}
			patterns := make([]racePattern, 0, len(patternMap))
			for _, p := range patternMap {
				patterns = append(patterns, *p)
			}
			sort.Slice(patterns, func(i, j int) bool {
				if patterns[i].Count != patterns[j].Count {
					return patterns[i].Count > patterns[j].Count
				}
				if patterns[i].Status != patterns[j].Status {
					return patterns[i].Status < patterns[j].Status
				}
				return patterns[i].BodySHA256 < patterns[j].BodySHA256
			})
			patternOut := make([]map[string]any, 0, len(patterns))
			for _, p := range patterns {
				patternOut = append(patternOut, map[string]any{
					"status": p.Status, "body_sha256": p.BodySHA256, "count": p.Count, "body_preview": p.BodyPreview,
				})
			}
			varying := raceProbeVaryingFields(jsonAttempts, a.IgnoreFields)
			verdict := "uniform"
			if a.SuccessContains != "" && successCount > maxSuccess {
				verdict = "race_lead"
			} else if len(varying) > 0 || len(patternOut) > 1 {
				verdict = "variable"
			}
			statusOut := make([]map[string]any, 0, len(statusCounts))
			for status, n := range statusCounts {
				statusOut = append(statusOut, map[string]any{"status": status, "count": n})
			}
			sort.Slice(statusOut, func(i, j int) bool {
				return statusOut[i]["status"].(int) < statusOut[j]["status"].(int)
			})
			out := map[string]any{
				"attempted": count, "completed": completed,
				"attempts":       attempts,
				"status_counts":  statusOut,
				"patterns":       patternOut,
				"varying_fields": varying,
				"verdict":        verdict,
				"note":           "A varying field, a distinct body hash or an extra success is a lead, not proof. Dynamic CSRF tokens, timestamps and request ids also vary; confirm the business invariant (balance, stock, coupon quota) and that the endpoint's state actually changed more than once.",
			}
			if a.SuccessContains != "" {
				out["success_contains"] = a.SuccessContains
				out["success_count"] = successCount
				out["max_success"] = maxSuccess
			}
			return jsonResult(out)
		})
}

func raceProbeJSONFields(body []byte) map[string]string {
	if len(body) == 0 {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil
	}
	out := map[string]string{}
	raceProbeWalkJSON("", v, out, 0)
	if len(out) == 0 {
		return nil
	}
	return out
}

func raceProbeWalkJSON(prefix string, v any, out map[string]string, depth int) {
	if depth > 8 || len(out) >= 200 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			next := k
			if prefix != "" {
				next = prefix + "." + k
			}
			raceProbeWalkJSON(next, x[k], out, depth+1)
		}
	case []any:
		for i, item := range x {
			next := fmt.Sprintf("%s[%d]", prefix, i)
			raceProbeWalkJSON(next, item, out, depth+1)
		}
	default:
		if prefix != "" {
			out[prefix] = raceProbeScalarString(x)
		}
	}
}

func raceProbeScalarString(v any) string {
	var s string
	switch x := v.(type) {
	case string:
		s = x
	case json.Number:
		s = x.String()
	case float64:
		s = strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		s = strconv.FormatBool(x)
	case nil:
		s = "null"
	default:
		s = fmt.Sprint(x)
	}
	if len([]rune(s)) > 200 {
		s = string([]rune(s)[:200]) + "...(truncated)"
	}
	return s
}

func raceProbeVaryingFields(attempts []raceAttempt, ignore []string) []map[string]any {
	values := map[string]map[string]int{}
	present := map[string]int{}
	for _, att := range attempts {
		for k, v := range att.Fields {
			if raceProbeIgnored(k, ignore) {
				continue
			}
			if values[k] == nil {
				values[k] = map[string]int{}
			}
			values[k][v]++
			present[k]++
		}
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]map[string]any, 0)
	for _, k := range keys {
		if len(values[k]) <= 1 && present[k] == len(attempts) {
			continue
		}
		vals := make([]map[string]any, 0, len(values[k]))
		for v, n := range values[k] {
			vals = append(vals, map[string]any{"value": v, "count": n})
		}
		sort.Slice(vals, func(i, j int) bool {
			if vals[i]["count"].(int) != vals[j]["count"].(int) {
				return vals[i]["count"].(int) > vals[j]["count"].(int)
			}
			return vals[i]["value"].(string) < vals[j]["value"].(string)
		})
		out = append(out, map[string]any{
			"path": k, "distinct": len(values[k]), "missing": len(attempts) - present[k], "values": vals,
		})
		if len(out) >= raceProbeMaxFields {
			break
		}
	}
	return out
}

func raceProbeIgnored(path string, ignore []string) bool {
	for _, p := range ignore {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.HasSuffix(p, "*") {
			if strings.HasPrefix(path, strings.TrimSuffix(p, "*")) {
				return true
			}
			continue
		}
		if path == p {
			return true
		}
	}
	return false
}
