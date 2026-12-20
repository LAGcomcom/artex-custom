package agent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	webToolDefaultTimeout  = 15 * time.Second
	webToolMaxTimeout      = 60 * time.Second
	webToolDefaultMaxBody  = 1 << 20
	webToolMaxBody         = 5 << 20
	webToolMaxHeaderValue  = 8 << 10
	webToolMaxPreviewRunes = 600
)

// SetHTTPConfig wires the recording proxy and its CA into the tools' HTTP
// clients. Worker.Execute sets it from Worker.SetProxy, so authz_diff /
// param_probe / http_request share WebFetch's proxy, target gate and capture
// path instead of opening a raw client of their own.
func (t *ToolSet) SetHTTPConfig(proxy, caCert string) {
	t.httpProxy = strings.TrimSpace(proxy)
	t.httpCACert = strings.TrimSpace(caCert)
}

type webRequestSpec struct {
	URL             string
	Method          string
	Headers         map[string]string
	Cookies         map[string]string
	Body            string
	FollowRedirects bool
	Timeout         time.Duration
	MaxBody         int64
}

type webResponse struct {
	URL         string            `json:"url"`
	Method      string            `json:"method,omitempty"`
	Status      int               `json:"status"`
	ContentType string            `json:"content_type,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        string            `json:"body,omitempty"`
	BodyBytes   int               `json:"body_bytes"`
	BodySHA256  string            `json:"body_sha256"`
	Truncated   bool              `json:"truncated"`
	DurationMS  int64             `json:"duration_ms"`
	Redirects   []string          `json:"redirects,omitempty"`
}

type webDigest struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	BodyBytes   int    `json:"body_bytes"`
	BodySHA256  string `json:"body_sha256"`
	BodyPreview string `json:"body_preview,omitempty"`
	Truncated   bool   `json:"truncated"`
	DurationMS  int64  `json:"duration_ms"`
}

// webToolClient builds the same kind of client as WebFetch: the recording
// proxy, the CA that verifies its MITM certs, the target gate's dialer and
// redirect policy. No direct retry: a request that must be evidence cannot
// silently leave the recording path.
func (t *ToolSet) webToolClient(ctx context.Context, toolName string) (*http.Client, error) {
	_, scoped := intercept.TargetScopeFromContext(ctx)
	dialer := intercept.PinnedDialer(toolName, scoped)
	checkRedirect := intercept.RedirectCheck(toolName)
	if SandboxRequired() {
		policyFn := func(callCtx context.Context) *sandbox.EgressPolicy {
			if _, ok := SandboxRunInfoFromContext(callCtx); ok {
				return SandboxEgressPolicy(callCtx)
			}
			return SandboxEgressPolicy(ctx)
		}
		dialer = sandboxScopeDialContextDynamic(toolName, policyFn, SandboxProxyHop(t.httpProxy), dialer)
		checkRedirect = sandboxRedirectCheckDynamic(policyFn, checkRedirect)
	}
	return newWebToolClient(t.httpProxy, t.httpCACert, checkRedirect, dialer)
}

func newWebToolClient(proxy, caCert string, checkRedirect func(*http.Request, []*http.Request) error, dialer func(context.Context, string, string) (net.Conn, error)) (*http.Client, error) {
	tr := &http.Transport{
		DialContext:       dialer,
		DisableKeepAlives: true,
	}
	if proxy != "" {
		pu, err := url.Parse(proxy)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL: %w", err)
		}
		if pu.Scheme == "" {
			pu.Scheme = "http"
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	if caCert != "" {
		pem, err := os.ReadFile(caCert)
		if err != nil {
			return nil, fmt.Errorf("read proxy CA: %w", err)
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("proxy CA contains no certificate")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}
	}
	return &http.Client{Transport: tr, CheckRedirect: checkRedirect}, nil
}

func (t *ToolSet) executeWebRequest(ctx context.Context, toolName string, spec webRequestSpec) (*webResponse, error) {
	if strings.TrimSpace(spec.URL) == "" {
		return nil, errors.New("url is required")
	}
	u, err := url.Parse(spec.URL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("url must be an absolute http:// or https:// URL")
	}
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = http.MethodGet
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = webToolDefaultTimeout
	}
	if timeout > webToolMaxTimeout {
		timeout = webToolMaxTimeout
	}
	maxBody := spec.MaxBody
	if maxBody <= 0 {
		maxBody = webToolDefaultMaxBody
	}
	if maxBody > webToolMaxBody {
		maxBody = webToolMaxBody
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), strings.NewReader(spec.Body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	for k, v := range spec.Headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "artex-webtool/1.0")
	}
	for k, v := range spec.Cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	client, err := t.webToolClient(ctx, toolName)
	if err != nil {
		return nil, err
	}
	redirects := []string{}
	baseCheck := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		redirects = append(redirects, req.URL.String())
		if !spec.FollowRedirects {
			return http.ErrUseLastResponse
		}
		if baseCheck != nil {
			return baseCheck(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req = req.WithContext(runCtx)
	start := time.Now()
	resp, err := egress.Do(egress.Current(), runCtx, u, func() (*http.Response, error) {
		return client.Do(req)
	})
	elapsed := time.Since(start)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if readErr != nil {
		return nil, fmt.Errorf("read response: %w", readErr)
	}
	truncated := int64(len(data)) > maxBody
	if truncated {
		data = data[:maxBody]
	}
	headers := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		headers[k] = webToolLimitString(strings.Join(vals, ", "), webToolMaxHeaderValue)
	}
	return &webResponse{
		URL:         resp.Request.URL.String(),
		Method:      method,
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Headers:     headers,
		Body:        string(data),
		BodyBytes:   len(data),
		BodySHA256:  webToolSHA256(data),
		Truncated:   truncated,
		DurationMS:  elapsed.Milliseconds(),
		Redirects:   redirects,
	}, nil
}

func (t *ToolSet) httpRequest() actool.CoreTool {
	return writeTool("http_request",
		"Send one arbitrary HTTP(S) request through the platform's recording proxy and target gate. Supports method, headers, cookies, body, redirect control and a bounded response body. Use it for API replay, authenticated checks, manual proof, and as the low-level primitive behind authz_diff and param_probe. Every request is captured as traffic and is gated by the task's scope. For a page, WebFetch is still the read-only choice; this tool is for requests WebFetch cannot express (POST/PUT/PATCH/DELETE, custom headers, bodies).",
		obj(map[string]any{
			"url":              str("absolute http:// or https:// URL"),
			"method":           str("HTTP method, default GET"),
			"identity":         str("optional named HTTP identity from http_identity/http_login; its headers and cookies are merged in, and explicit headers/cookies on this call win"),
			"headers":          map[string]any{"type": "object", "description": "request headers; a Host key is applied as the request host", "additionalProperties": map[string]any{"type": "string"}},
			"cookies":          map[string]any{"type": "object", "description": "cookies to send", "additionalProperties": map[string]any{"type": "string"}},
			"body":             str("request body, sent as-is"),
			"follow_redirects": map[string]any{"type": "boolean", "description": "follow 3xx responses through the same target gate (default false, so the redirect response is returned)"},
			"timeout_ms":       intp("request timeout in milliseconds; default 15000, max 60000"),
			"max_body_bytes":   intp("maximum response body bytes; default 1048576, max 5242880"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL             string            `json:"url"`
				Method          string            `json:"method"`
				Identity        string            `json:"identity"`
				Headers         map[string]string `json:"headers"`
				Cookies         map[string]string `json:"cookies"`
				Body            string            `json:"body"`
				FollowRedirects bool              `json:"follow_redirects"`
				TimeoutMS       int               `json:"timeout_ms"`
				MaxBodyBytes    int64             `json:"max_body_bytes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			headers, cookies, ierr := t.resolveWebIdentityFor(ctx, a.Identity, a.URL, a.Headers, a.Cookies)
			if ierr != nil {
				return actool.Errorf(ierr.Error()), nil
			}
			res, err := t.executeWebRequest(ctx, "http_request", webRequestSpec{
				URL: a.URL, Method: a.Method, Headers: headers, Cookies: cookies, Body: a.Body,
				FollowRedirects: a.FollowRedirects, Timeout: time.Duration(a.TimeoutMS) * time.Millisecond, MaxBody: a.MaxBodyBytes,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		})
}

func (t *ToolSet) authzDiff() actool.CoreTool {
	return writeTool("authz_diff",
		"Send the same request under two identities (two Cookie/Token/header sets) and compare the responses. This is the BOLA/IDOR/BFLA differential primitive: status, content type, body length, body hash, and JSON field differences. A differing response is a lead, not proof by itself: establish which identity owns the object and which fields are expected to differ. Keep both identities inside the authorized task scope.",
		obj(map[string]any{
			"url":     str("absolute http:// or https:// URL"),
			"method":  str("HTTP method, default GET"),
			"headers": map[string]any{"type": "object", "description": "headers common to both requests", "additionalProperties": map[string]any{"type": "string"}},
			"cookies": map[string]any{"type": "object", "description": "cookies common to both requests", "additionalProperties": map[string]any{"type": "string"}},
			"body":    str("request body common to both requests"),
			"identity_a": map[string]any{
				"type":        "object",
				"description": "first identity's headers and cookies; identity_b must differ in the authorization material",
				"properties": map[string]any{
					"identity": str("optional named HTTP identity from http_identity/http_login; its headers/cookies are merged in"),
					"headers":  map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
					"cookies":  map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
				},
			},
			"identity_b": map[string]any{
				"type":        "object",
				"description": "second identity's headers and cookies",
				"properties": map[string]any{
					"identity": str("optional named HTTP identity from http_identity/http_login; its headers/cookies are merged in"),
					"headers":  map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
					"cookies":  map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
				},
			},
			"follow_redirects": map[string]any{"type": "boolean", "description": "follow 3xx through the target gate (default false)"},
			"timeout_ms":       intp("per-request timeout in milliseconds; default 15000, max 60000"),
			"max_body_bytes":   intp("maximum response body bytes per identity; default 1048576, max 5242880"),
		}, "url", "identity_a", "identity_b"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL       string            `json:"url"`
				Method    string            `json:"method"`
				Headers   map[string]string `json:"headers"`
				Cookies   map[string]string `json:"cookies"`
				Body      string            `json:"body"`
				IdentityA struct {
					Identity string            `json:"identity"`
					Headers  map[string]string `json:"headers"`
					Cookies  map[string]string `json:"cookies"`
				} `json:"identity_a"`
				IdentityB struct {
					Identity string            `json:"identity"`
					Headers  map[string]string `json:"headers"`
					Cookies  map[string]string `json:"cookies"`
				} `json:"identity_b"`
				FollowRedirects bool  `json:"follow_redirects"`
				TimeoutMS       int   `json:"timeout_ms"`
				MaxBodyBytes    int64 `json:"max_body_bytes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			base := webRequestSpec{
				URL: a.URL, Method: a.Method, Headers: a.Headers, Cookies: a.Cookies, Body: a.Body,
				FollowRedirects: a.FollowRedirects, Timeout: time.Duration(a.TimeoutMS) * time.Millisecond, MaxBody: a.MaxBodyBytes,
			}
			left := base
			right := base
			leftHeaders, leftCookies, ierr := t.resolveWebIdentityFor(ctx, a.IdentityA.Identity, a.URL, webToolMergeStringMap(base.Headers, a.IdentityA.Headers), webToolMergeStringMap(base.Cookies, a.IdentityA.Cookies))
			if ierr != nil {
				return actool.Errorf("identity_a: " + ierr.Error()), nil
			}
			rightHeaders, rightCookies, ierr := t.resolveWebIdentityFor(ctx, a.IdentityB.Identity, a.URL, webToolMergeStringMap(base.Headers, a.IdentityB.Headers), webToolMergeStringMap(base.Cookies, a.IdentityB.Cookies))
			if ierr != nil {
				return actool.Errorf("identity_b: " + ierr.Error()), nil
			}
			left.Headers, left.Cookies = leftHeaders, leftCookies
			right.Headers, right.Cookies = rightHeaders, rightCookies
			ra, err := t.executeWebRequest(ctx, "authz_diff", left)
			if err != nil {
				return actool.Errorf("identity_a: " + err.Error()), nil
			}
			rb, err := t.executeWebRequest(ctx, "authz_diff", right)
			if err != nil {
				return actool.Errorf("identity_b: " + err.Error()), nil
			}
			da, db := webDigestOf(ra), webDigestOf(rb)
			diffs := []map[string]any{}
			if da.Status != db.Status {
				diffs = append(diffs, map[string]any{"field": "status", "a": da.Status, "b": db.Status})
			}
			if !strings.EqualFold(da.ContentType, db.ContentType) {
				diffs = append(diffs, map[string]any{"field": "content_type", "a": da.ContentType, "b": db.ContentType})
			}
			if da.BodySHA256 != db.BodySHA256 {
				diffs = append(diffs, map[string]any{"field": "body_sha256", "a": da.BodySHA256, "b": db.BodySHA256})
			}
			jsonDiffs := []map[string]any{}
			if !ra.Truncated && !rb.Truncated {
				jsonDiffs = webJSONDiffs([]byte(ra.Body), []byte(rb.Body))
			}
			verdict := "same"
			if len(diffs) > 0 || len(jsonDiffs) > 0 {
				verdict = "different"
			}
			return jsonResult(map[string]any{
				"a": da, "b": db,
				"same_status":      da.Status == db.Status,
				"same_body_sha256": da.BodySHA256 == db.BodySHA256,
				"differences":      diffs,
				"json_differences": jsonDiffs,
				"verdict":          verdict,
				"note":             "Different responses are a lead, not proof. Confirm object ownership, expected permissions, and whether dynamic content (CSRF token, timestamp, request id) explains the diff.",
			})
		})
}

func (t *ToolSet) paramProbe() actool.CoreTool {
	return writeTool("param_probe",
		"Probe one parameter with a bounded set of harmless detection payloads (quote/error, reflected XSS, command injection, template injection). Compare every response to a baseline: status, length, reflection, known error signatures and timing. This is a triage tool, not a proof: a reflected/error hit must be followed by a manual payload that demonstrates impact. Use a small payload list on a single parameter; do not turn it into a volume scanner.",
		obj(map[string]any{
			"url":      str("absolute http:// or https:// URL, with or without the parameter"),
			"method":   str("HTTP method, default GET"),
			"identity": str("optional named HTTP identity from http_identity/http_login; its headers and cookies are merged in"),
			"param":    str("parameter name to inject"),
			"value":    str("baseline value for the parameter; default empty"),
			"location": map[string]any{
				"type": "string", "description": "where to inject: query (default), form, json, header or cookie",
				"enum": []any{"query", "form", "json", "header", "cookie"},
			},
			"payloads":         map[string]any{"type": "array", "description": "optional custom payloads; capped at 20; defaults to a small quote/XSS/command/SSTI set", "items": map[string]any{"type": "string"}},
			"headers":          map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"cookies":          map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"body":             str("baseline body for form/json locations; for json it must be an object"),
			"follow_redirects": map[string]any{"type": "boolean", "description": "follow 3xx through the target gate (default false)"},
			"timeout_ms":       intp("per-request timeout in milliseconds; default 15000, max 60000"),
			"max_body_bytes":   intp("maximum response body bytes per probe; default 1048576, max 5242880"),
		}, "url", "param"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL             string            `json:"url"`
				Method          string            `json:"method"`
				Identity        string            `json:"identity"`
				Param           string            `json:"param"`
				Value           string            `json:"value"`
				Location        string            `json:"location"`
				Payloads        []string          `json:"payloads"`
				Headers         map[string]string `json:"headers"`
				Cookies         map[string]string `json:"cookies"`
				Body            string            `json:"body"`
				FollowRedirects bool              `json:"follow_redirects"`
				TimeoutMS       int               `json:"timeout_ms"`
				MaxBodyBytes    int64             `json:"max_body_bytes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			a.Param = strings.TrimSpace(a.Param)
			if a.Param == "" {
				return actool.Errorf("param is required"), nil
			}
			location := strings.ToLower(strings.TrimSpace(a.Location))
			if location == "" {
				location = "query"
			}
			switch location {
			case "query", "form", "json", "header", "cookie":
			default:
				return actool.Errorf("location must be query, form, json, header or cookie"), nil
			}
			payloads := a.Payloads
			if len(payloads) == 0 {
				payloads = append([]string(nil), webToolDefaultPayloads...)
			}
			if len(payloads) > 20 {
				payloads = payloads[:20]
			}
			headers, cookies, ierr := t.resolveWebIdentityFor(ctx, a.Identity, a.URL, a.Headers, a.Cookies)
			if ierr != nil {
				return actool.Errorf(ierr.Error()), nil
			}
			base := webRequestSpec{
				URL: a.URL, Method: a.Method, Headers: headers, Cookies: cookies, Body: a.Body,
				FollowRedirects: a.FollowRedirects, Timeout: time.Duration(a.TimeoutMS) * time.Millisecond, MaxBody: a.MaxBodyBytes,
			}
			baselineSpec, err := webToolBuildProbe(base, location, a.Param, a.Value)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			baseline, err := t.executeWebRequest(ctx, "param_probe", baselineSpec)
			if err != nil {
				return actool.Errorf("baseline: " + err.Error()), nil
			}
			bd := webDigestOf(baseline)
			results := make([]map[string]any, 0, len(payloads))
			interesting := 0
			for _, payload := range payloads {
				spec, err := webToolBuildProbe(base, location, a.Param, payload)
				if err != nil {
					results = append(results, map[string]any{"payload": payload, "error": err.Error()})
					continue
				}
				resp, err := t.executeWebRequest(ctx, "param_probe", spec)
				if err != nil {
					results = append(results, map[string]any{"payload": payload, "error": err.Error()})
					continue
				}
				digest := webDigestOf(resp)
				reflected := webToolReflected(resp.Body, payload)
				errorSig := webToolErrorSignature(resp.Body)
				delta := digest.BodyBytes - bd.BodyBytes
				hit := reflected || errorSig != "" || digest.Status != bd.Status || webToolLengthInteresting(delta, bd.BodyBytes)
				if hit {
					interesting++
				}
				item := map[string]any{
					"payload": payload, "status": digest.Status, "body_bytes": digest.BodyBytes,
					"length_delta": delta, "reflected": reflected, "error_signature": errorSig,
					"duration_ms": digest.DurationMS, "interesting": hit,
					"body_preview": webToolPreview(resp.Body, 300),
				}
				results = append(results, item)
			}
			return jsonResult(map[string]any{
				"baseline":          bd,
				"location":          location,
				"param":             a.Param,
				"results":           results,
				"interesting_count": interesting,
				"note":              "Reflection, an error string, or a length/status delta is a lead. Confirm with a manual payload that demonstrates actual impact; a WAF block or a static 404 is not a vulnerability.",
			})
		})
}

var webToolDefaultPayloads = []string{
	"'",
	"\"",
	"' OR '1'='1",
	"<script>alert(1)</script>",
	"\"><img src=x onerror=alert(1)>",
	";id",
	"|id",
	"$(id)",
	"{{7*7}}",
}

var webToolErrorPattern = regexp.MustCompile("(?i)(SQL syntax|mysql_fetch|ORA-[0-9]{4,}|PostgreSQL.*ERROR|SQLite.*error|unclosed quotation mark|quoted string not properly terminated|TemplateSyntaxError|Twig.*error|Smarty.*error|Jinja2.*error|UndefinedError|command not found|/bin/sh:.*not found|uid=[0-9]+\\([^)]+\\) gid=)")

func webToolBuildProbe(base webRequestSpec, location, param, value string) (webRequestSpec, error) {
	out := base
	out.Headers = webToolMergeStringMap(nil, base.Headers)
	out.Cookies = webToolMergeStringMap(nil, base.Cookies)
	switch location {
	case "query":
		u, err := url.Parse(base.URL)
		if err != nil || u.Host == "" {
			return out, errors.New("url must be an absolute http:// or https:// URL")
		}
		q := u.Query()
		q.Set(param, value)
		u.RawQuery = q.Encode()
		out.URL = u.String()
	case "form":
		vals, err := url.ParseQuery(base.Body)
		if err != nil {
			return out, errors.New("body is not valid application/x-www-form-urlencoded data")
		}
		vals.Set(param, value)
		out.Body = vals.Encode()
		out.Headers["Content-Type"] = "application/x-www-form-urlencoded"
	case "json":
		obj := map[string]any{}
		if strings.TrimSpace(base.Body) != "" {
			if err := json.Unmarshal([]byte(base.Body), &obj); err != nil {
				return out, errors.New("body must be a JSON object for location=json")
			}
		}
		obj[param] = value
		b, err := json.Marshal(obj)
		if err != nil {
			return out, err
		}
		out.Body = string(b)
		out.Headers["Content-Type"] = "application/json"
	case "header":
		out.Headers[param] = value
	case "cookie":
		out.Cookies[param] = value
	}
	return out, nil
}

func webToolMergeStringMap(base, extra map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func webDigestOf(r *webResponse) webDigest {
	return webDigest{
		Status: r.Status, ContentType: r.ContentType, BodyBytes: r.BodyBytes,
		BodySHA256: r.BodySHA256, BodyPreview: webToolPreview(r.Body, webToolMaxPreviewRunes),
		Truncated: r.Truncated, DurationMS: r.DurationMS,
	}
}

func webToolSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func webToolPreview(s string, maxRunes int) string {
	s = strings.ReplaceAll(s, string(rune(0)), "")
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "...(truncated)"
}

func webToolLimitString(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes] + "...(truncated)"
}

func webToolReflected(body, payload string) bool {
	if payload == "" {
		return false
	}
	if strings.Contains(body, payload) {
		return true
	}
	if strings.Contains(body, html.EscapeString(payload)) {
		return true
	}
	return strings.Contains(body, url.QueryEscape(payload))
}

func webToolErrorSignature(body string) string {
	return webToolErrorPattern.FindString(body)
}

func webToolLengthInteresting(delta, baseline int) bool {
	if delta == 0 {
		return false
	}
	threshold := baseline / 5
	if threshold < 20 {
		threshold = 20
	}
	if delta < 0 {
		delta = -delta
	}
	return delta > threshold
}

func webJSONDiffs(a, b []byte) []map[string]any {
	var ja, jb any
	if json.Unmarshal(a, &ja) != nil || json.Unmarshal(b, &jb) != nil {
		return nil
	}
	out := []map[string]any{}
	webJSONDiffValue("$", ja, jb, &out, 0)
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

func webJSONDiffValue(path string, a, b any, out *[]map[string]any, depth int) {
	if len(*out) >= 40 || depth > 5 {
		if !reflect.DeepEqual(a, b) {
			*out = append(*out, map[string]any{"path": path, "a": webToolJSONValue(a), "b": webToolJSONValue(b)})
		}
		return
	}
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok {
			*out = append(*out, map[string]any{"path": path, "a": webToolJSONValue(a), "b": webToolJSONValue(b)})
			return
		}
		keys := make([]string, 0, len(av)+len(bv))
		seen := map[string]bool{}
		for k := range av {
			seen[k] = true
			keys = append(keys, k)
		}
		for k := range bv {
			if !seen[k] {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			webJSONDiffValue(path+"."+k, av[k], bv[k], out, depth+1)
		}
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			*out = append(*out, map[string]any{"path": path, "a": webToolJSONValue(a), "b": webToolJSONValue(b)})
			return
		}
		for i := range av {
			webJSONDiffValue(fmt.Sprintf("%s[%d]", path, i), av[i], bv[i], out, depth+1)
		}
	default:
		if !reflect.DeepEqual(a, b) {
			*out = append(*out, map[string]any{"path": path, "a": webToolJSONValue(a), "b": webToolJSONValue(b)})
		}
	}
}

func webToolJSONValue(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return webToolLimitString(x, 300)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return x
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return fmt.Sprintf("%v", x)
		}
		return webToolLimitString(string(b), 300)
	}
}
