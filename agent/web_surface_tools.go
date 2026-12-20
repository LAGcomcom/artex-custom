package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// js_surface is the deterministic half of JavaScript reconnaissance: fetch a
// page (or a set of JS files), pull same-origin script bodies through the same
// recording proxy as every other web tool, and reduce them to endpoints,
// parameter names, source maps and secret leads. It never treats an extracted
// string as a finding; the caller still has to request the endpoint.
const (
	jsSurfaceDefaultMaxScripts = 15
	jsSurfaceMaxScripts        = 50
	jsSurfaceDefaultMaxBytes   = 1 << 20
	jsSurfaceMaxBytes          = 5 << 20
	jsSurfaceMaxEndpoints      = 300
	jsSurfaceMaxSecrets        = 100
	jsSurfaceMaxBaseURLs       = 30
	jsSurfaceMaxSourceMaps     = 50
)

type jsEndpoint struct {
	Method string   `json:"method"`
	Path   string   `json:"path"`
	Params []string `json:"params,omitempty"`
	Kind   string   `json:"kind,omitempty"`
	Source string   `json:"source,omitempty"`
	Count  int      `json:"count,omitempty"`
}

type jsSecret struct {
	Kind    string `json:"kind"`
	Preview string `json:"preview"`
	SHA256  string `json:"sha256"`
	Source  string `json:"source,omitempty"`
}

type jsAnalysis struct {
	Endpoints  []jsEndpoint
	Secrets    []jsSecret
	SourceMaps []string
	BaseURLs   []string
}

var (
	reHTMLScript    = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)
	reScriptSrcAttr = regexp.MustCompile(`(?is)\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	reScriptType    = regexp.MustCompile(`(?is)\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)

	reJSFetch      = regexp.MustCompile("(?i)\\bfetch\\s*\\(\\s*[\\x22\\x27\\x60]([^\\x22\\x27\\x60\\s]+)")
	reJSAxios      = regexp.MustCompile("(?i)\\baxios\\s*\\.\\s*(get|post|put|patch|delete|head|options)\\s*\\(\\s*[\\x22\\x27\\x60]([^\\x22\\x27\\x60]+)")
	reJSJQuery     = regexp.MustCompile("(?i)\\$\\.(get|post)\\s*\\(\\s*[\\x22\\x27\\x60]([^\\x22\\x27\\x60]+)")
	reJSLiteral    = regexp.MustCompile("[\\x22\\x27\\x60](https?://[^\\x22\\x27\\x60\\s]+|/[A-Za-z0-9_\\-./{}$:%@!~?&=+\\[\\]]+)[\\x22\\x27\\x60]")
	reJSMethod     = regexp.MustCompile("(?i)\\bmethod\\s*:\\s*[\\x22\\x27\\x60](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)")
	reJSBaseURL    = regexp.MustCompile("(?i)\\b(base_?url|api_?base|apibase)\\s*[:=]\\s*[\\x22\\x27\\x60]([^\\x22\\x27\\x60]+)")
	reJSSourceMap  = regexp.MustCompile("(?i)sourceMappingURL\\s*=\\s*([^\\s*\\x22\\x27]+)")
	reJSMapLiteral = regexp.MustCompile("(?i)[\\x22\\x27\\x60]([^\\x22\\x27\\x60\\s]+\\.map)[\\x22\\x27\\x60]")
)

type jsSecretPattern struct {
	kind  string
	re    *regexp.Regexp
	group int
}

var jsSecretPatterns = []jsSecretPattern{
	{"aws_access_key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), 0},
	{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`), 0},
	{"slack_token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z\-]{10,}\b`), 0},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b`), 0},
	{"private_key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), 0},
	{"stripe_live_key", regexp.MustCompile(`\bsk_live_[0-9A-Za-z]{16,}\b`), 0},
	{"generic_secret", regexp.MustCompile("(?i)\\b(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\\b\\s*[:=]\\s*[\\x22\\x27\\x60]([A-Za-z0-9_\\-./+=]{12,})[\\x22\\x27\\x60]"), 2},
}

// analyzeJSSurface is pure: body in, structured leads out. Golden tests cover
// it without a network, and the tool handler only adds fetch/aggregation.
func analyzeJSSurface(body string, source string) jsAnalysis {
	var out jsAnalysis
	seenEndpoint := map[string]*jsEndpoint{}
	seenSecret := map[string]bool{}
	seenMap := map[string]bool{}
	seenBase := map[string]bool{}

	addEndpoint := func(ep jsEndpoint) {
		ep.Path = strings.TrimSpace(ep.Path)
		if !jsLooksLikeRoute(ep.Path) {
			return
		}
		if ep.Method == "" {
			ep.Method = "GET"
		}
		ep.Method = strings.ToUpper(ep.Method)
		if params := jsQueryParams(ep.Path); len(params) > 0 {
			ep.Params = params
		}
		key := ep.Method + " " + ep.Path
		if prev, ok := seenEndpoint[key]; ok {
			prev.Count++
			return
		}
		ep.Count = 1
		ep.Source = source
		seenEndpoint[key] = &ep
	}

	for _, m := range reJSFetch.FindAllStringSubmatchIndex(body, -1) {
		raw := body[m[2]:m[3]]
		method := "GET"
		if mm := reJSMethod.FindStringSubmatch(body[m[1]:jsMin(m[1]+260, len(body))]); mm != nil {
			method = strings.ToUpper(mm[1])
		}
		addEndpoint(jsEndpoint{Method: method, Path: raw, Kind: "fetch"})
	}
	for _, m := range reJSAxios.FindAllStringSubmatch(body, -1) {
		addEndpoint(jsEndpoint{Method: strings.ToUpper(m[1]), Path: m[2], Kind: "axios"})
	}
	for _, m := range reJSJQuery.FindAllStringSubmatch(body, -1) {
		addEndpoint(jsEndpoint{Method: strings.ToUpper(m[1]), Path: m[2], Kind: "jquery"})
	}
	for _, m := range reJSLiteral.FindAllStringSubmatch(body, -1) {
		raw := m[1]
		kind := "literal"
		if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
			kind = "url"
		}
		addEndpoint(jsEndpoint{Method: "GET", Path: raw, Kind: kind})
	}
	for _, m := range reJSBaseURL.FindAllStringSubmatch(body, -1) {
		v := strings.TrimSpace(m[2])
		if v != "" && !seenBase[v] {
			seenBase[v] = true
			out.BaseURLs = append(out.BaseURLs, v)
		}
	}
	for _, m := range reJSSourceMap.FindAllStringSubmatch(body, -1) {
		v := strings.TrimSpace(m[1])
		if v != "" && !seenMap[v] {
			seenMap[v] = true
			out.SourceMaps = append(out.SourceMaps, v)
		}
	}
	for _, m := range reJSMapLiteral.FindAllStringSubmatch(body, -1) {
		v := strings.TrimSpace(m[1])
		if v != "" && !seenMap[v] {
			seenMap[v] = true
			out.SourceMaps = append(out.SourceMaps, v)
		}
	}
	for _, p := range jsSecretPatterns {
		for _, m := range p.re.FindAllStringSubmatch(body, -1) {
			value := m[p.group]
			if jsPlaceholderSecret(value) {
				continue
			}
			hash := jsSHA256([]byte(value))
			if seenSecret[hash] {
				continue
			}
			seenSecret[hash] = true
			out.Secrets = append(out.Secrets, jsSecret{
				Kind: p.kind, Preview: jsSecretPreview(value), SHA256: hash, Source: source,
			})
		}
	}

	out.Endpoints = make([]jsEndpoint, 0, len(seenEndpoint))
	for _, ep := range seenEndpoint {
		out.Endpoints = append(out.Endpoints, *ep)
	}
	sort.Slice(out.Endpoints, func(i, j int) bool {
		if out.Endpoints[i].Path == out.Endpoints[j].Path {
			return out.Endpoints[i].Method < out.Endpoints[j].Method
		}
		return out.Endpoints[i].Path < out.Endpoints[j].Path
	})
	sort.Slice(out.Secrets, func(i, j int) bool { return out.Secrets[i].Kind < out.Secrets[j].Kind })
	if len(out.BaseURLs) > jsSurfaceMaxBaseURLs {
		out.BaseURLs = out.BaseURLs[:jsSurfaceMaxBaseURLs]
	}
	if len(out.SourceMaps) > jsSurfaceMaxSourceMaps {
		out.SourceMaps = out.SourceMaps[:jsSurfaceMaxSourceMaps]
	}
	return out
}

func jsLooksLikeRoute(raw string) bool {
	if raw == "" || len(raw) > 500 {
		return false
	}
	if strings.HasPrefix(raw, "//") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	p := u.Path
	if p == "" || p == "/" || !strings.Contains(p, "/") {
		return false
	}
	switch strings.ToLower(path.Ext(p)) {
	case ".js", ".mjs", ".cjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm", ".mp3", ".wav", ".pdf", ".zip":
		return false
	}
	lower := strings.ToLower(p)
	for _, bad := range []string{"/node_modules/", "/webpack/", "/static/js/", "/static/css/"} {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	return true
}

func jsQueryParams(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return nil
	}
	keys := make([]string, 0, 8)
	seen := map[string]bool{}
	for k := range u.Query() {
		if k != "" && !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func jsPlaceholderSecret(v string) bool {
	l := strings.ToLower(v)
	if len(v) < 6 {
		return true
	}
	for _, bad := range []string{"your", "example", "placeholder", "changeme", "xxxx", "****", "redacted", "sample"} {
		if strings.Contains(l, bad) {
			return true
		}
	}
	return strings.Contains(v, "${") || strings.Contains(v, "{{")
}

func jsSecretPreview(v string) string {
	if len(v) <= 8 {
		return strings.Repeat("*", len(v))
	}
	return v[:4] + "…" + v[len(v)-4:] + fmt.Sprintf(" (%d chars)", len(v))
}

func jsSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func jsMin(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// extractHTMLScripts returns external script URLs and inline script bodies.
// Inline blocks whose type is not JavaScript (JSON-LD, templates) are skipped.
func extractHTMLScripts(body string, base *url.URL) (external []string, inline []string) {
	for _, m := range reHTMLScript.FindAllStringSubmatch(body, -1) {
		attrs, content := m[1], strings.TrimSpace(m[2])
		if src := scriptSrc(attrs); src != "" {
			ref, err := url.Parse(src)
			if err != nil {
				continue
			}
			resolved := base.ResolveReference(ref)
			if resolved.Scheme == "http" || resolved.Scheme == "https" {
				external = append(external, resolved.String())
			}
			continue
		}
		if content == "" {
			continue
		}
		if typ := scriptType(attrs); typ != "" {
			lt := strings.ToLower(typ)
			if !strings.Contains(lt, "javascript") && !strings.Contains(lt, "ecmascript") && !strings.Contains(lt, "module") {
				continue
			}
		}
		inline = append(inline, content)
	}
	return external, inline
}

func scriptSrc(attrs string) string {
	m := reScriptSrcAttr.FindStringSubmatch(attrs)
	if m == nil {
		return ""
	}
	for i := 1; i < len(m); i++ {
		if strings.TrimSpace(m[i]) != "" {
			return strings.TrimSpace(m[i])
		}
	}
	return ""
}

func scriptType(attrs string) string {
	m := reScriptType.FindStringSubmatch(attrs)
	if m == nil {
		return ""
	}
	for i := 1; i < len(m); i++ {
		if strings.TrimSpace(m[i]) != "" {
			return strings.TrimSpace(m[i])
		}
	}
	return ""
}

func sameOriginURL(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func jsURLIsScript(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch strings.ToLower(path.Ext(u.Path)) {
	case ".js", ".mjs", ".cjs":
		return true
	}
	return false
}

func jsBodyLooksScript(body string) bool {
	trimmed := strings.TrimSpace(body)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "<!doctype html") || strings.HasPrefix(lower, "<html") || strings.Contains(lower[:jsMin(len(lower), 512)], "<script") {
		return false
	}
	for _, prefix := range []string{"function", "var ", "let ", "const ", "import ", "export ", "(function", "!function", "window.", "/*", "//", "\"use strict\""} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func (t *ToolSet) jsSurface() actool.CoreTool {
	return writeTool("js_surface",
		"Extract the client-side attack surface from a page or a set of JavaScript files. Fetches same-origin <script src> blocks and inline scripts through the same recording proxy, gate and identity as http_request, then returns de-duplicated endpoints (fetch/axios/jQuery/URL literals with inferred methods and query parameters), baseURL values, source-map references and secret leads (AWS/Google/Slack/JWT/private-key/Stripe/generic assignment; only a redacted preview and SHA-256 are returned). Static extraction produces candidates, not findings: request the endpoints and confirm any secret in context before reporting.",
		obj(map[string]any{
			"url":              str("absolute http:// or https:// URL of a page or a JavaScript file"),
			"js_urls":          map[string]any{"type": "array", "description": "optional additional JavaScript URLs to analyse directly (each still goes through the target gate)", "items": str("absolute http:// or https:// URL")},
			"identity":         str("optional named HTTP identity from http_identity/http_login; its headers and cookies are merged in"),
			"max_scripts":      intp("maximum same-origin external scripts to fetch; default 15, max 50"),
			"max_bytes":        intp("maximum bytes read per script; default 1048576, max 5242880"),
			"timeout_ms":       intp("per-request timeout in milliseconds; default 15000, max 60000"),
			"follow_redirects": map[string]any{"type": "boolean", "description": "follow 3xx through the target gate (default true for the entry page)"},
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL             string   `json:"url"`
				JSUrls          []string `json:"js_urls"`
				Identity        string   `json:"identity"`
				MaxScripts      int      `json:"max_scripts"`
				MaxBytes        int64    `json:"max_bytes"`
				TimeoutMS       int      `json:"timeout_ms"`
				FollowRedirects bool     `json:"follow_redirects"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			a.URL = strings.TrimSpace(a.URL)
			if a.URL == "" {
				return actool.Errorf("url is required"), nil
			}
			maxScripts := a.MaxScripts
			if maxScripts <= 0 {
				maxScripts = jsSurfaceDefaultMaxScripts
			}
			if maxScripts > jsSurfaceMaxScripts {
				maxScripts = jsSurfaceMaxScripts
			}
			maxBytes := a.MaxBytes
			if maxBytes <= 0 {
				maxBytes = jsSurfaceDefaultMaxBytes
			}
			if maxBytes > jsSurfaceMaxBytes {
				maxBytes = jsSurfaceMaxBytes
			}
			timeout := time.Duration(a.TimeoutMS) * time.Millisecond
			if timeout <= 0 {
				timeout = webToolDefaultTimeout
			}
			headers, cookies, ierr := t.resolveWebIdentityFor(ctx, a.Identity, a.URL, nil, nil)
			if ierr != nil {
				return actool.Errorf(ierr.Error()), nil
			}
			entry, err := t.executeWebRequest(ctx, "js_surface", webRequestSpec{
				URL: a.URL, Headers: headers, Cookies: cookies,
				FollowRedirects: a.FollowRedirects, Timeout: timeout, MaxBody: maxBytes,
			})
			if err != nil {
				return actool.Errorf("entry: " + err.Error()), nil
			}
			entryURL, _ := url.Parse(entry.URL)
			entryIsJS := jsURLIsScript(entry.URL) || strings.Contains(strings.ToLower(entry.ContentType), "javascript") || strings.Contains(strings.ToLower(entry.ContentType), "ecmascript")
			if !entryIsJS && (entry.ContentType == "" || !strings.Contains(strings.ToLower(entry.ContentType), "html")) {
				entryIsJS = jsBodyLooksScript(entry.Body)
			}

			type scriptWork struct {
				url    string
				body   string
				inline bool
			}
			var work []scriptWork
			var skipped []map[string]any
			var errs []map[string]any

			if entryIsJS {
				work = append(work, scriptWork{url: entry.URL, body: entry.Body})
			} else {
				external, inline := extractHTMLScripts(entry.Body, entryURL)
				for i, body := range inline {
					work = append(work, scriptWork{url: fmt.Sprintf("%s#inline-%d", entry.URL, i+1), body: body, inline: true})
				}
				for _, ref := range external {
					refURL, perr := url.Parse(ref)
					if perr != nil {
						continue
					}
					if !sameOriginURL(entryURL, refURL) {
						skipped = append(skipped, map[string]any{"url": ref, "reason": "cross-origin script not fetched"})
						continue
					}
					if len(work) >= maxScripts {
						skipped = append(skipped, map[string]any{"url": ref, "reason": "max_scripts reached"})
						continue
					}
					resp, ferr := t.executeWebRequest(ctx, "js_surface", webRequestSpec{
						URL: ref, Headers: headers, Cookies: cookies,
						FollowRedirects: true, Timeout: timeout, MaxBody: maxBytes,
					})
					if ferr != nil {
						errs = append(errs, map[string]any{"url": ref, "error": ferr.Error()})
						continue
					}
					work = append(work, scriptWork{url: resp.URL, body: resp.Body})
				}
			}
			for _, u := range a.JSUrls {
				u = strings.TrimSpace(u)
				if u == "" {
					continue
				}
				if len(work) >= maxScripts+len(a.JSUrls) {
					break
				}
				jsHeaders, jsCookies := headers, cookies
				if strings.TrimSpace(a.Identity) != "" {
					jh, jc, jserr := t.resolveWebIdentityFor(ctx, a.Identity, u, nil, nil)
					if jserr != nil {
						errs = append(errs, map[string]any{"url": u, "error": jserr.Error()})
						continue
					}
					jsHeaders, jsCookies = jh, jc
				}
				resp, ferr := t.executeWebRequest(ctx, "js_surface", webRequestSpec{
					URL: u, Headers: jsHeaders, Cookies: jsCookies,
					FollowRedirects: true, Timeout: timeout, MaxBody: maxBytes,
				})
				if ferr != nil {
					errs = append(errs, map[string]any{"url": u, "error": ferr.Error()})
					continue
				}
				work = append(work, scriptWork{url: resp.URL, body: resp.Body})
			}
			if len(work) == 0 && entryIsJS {
				work = append(work, scriptWork{url: entry.URL, body: entry.Body})
			}

			allEndpoints := make([]jsEndpoint, 0)
			allSecrets := make([]jsSecret, 0)
			allMaps := make([]string, 0)
			allBase := make([]string, 0)
			seenEndpoint := map[string]int{}
			seenSecret := map[string]bool{}
			seenMap := map[string]bool{}
			seenBase := map[string]bool{}
			scriptSummaries := make([]map[string]any, 0, len(work))
			for _, sw := range work {
				analysis := analyzeJSSurface(sw.body, sw.url)
				for _, ep := range analysis.Endpoints {
					key := ep.Method + " " + ep.Path
					if idx, ok := seenEndpoint[key]; ok {
						allEndpoints[idx].Count += ep.Count
						continue
					}
					seenEndpoint[key] = len(allEndpoints)
					allEndpoints = append(allEndpoints, ep)
				}
				for _, sec := range analysis.Secrets {
					if seenSecret[sec.SHA256] {
						continue
					}
					seenSecret[sec.SHA256] = true
					allSecrets = append(allSecrets, sec)
				}
				for _, m := range analysis.SourceMaps {
					if !seenMap[m] {
						seenMap[m] = true
						allMaps = append(allMaps, m)
					}
				}
				for _, b := range analysis.BaseURLs {
					if !seenBase[b] {
						seenBase[b] = true
						allBase = append(allBase, b)
					}
				}
				scriptSummaries = append(scriptSummaries, map[string]any{
					"url": sw.url, "inline": sw.inline, "bytes": len(sw.body),
					"endpoints": len(analysis.Endpoints), "secrets": len(analysis.Secrets),
					"source_maps": len(analysis.SourceMaps),
				})
			}
			if len(allEndpoints) > jsSurfaceMaxEndpoints {
				allEndpoints = allEndpoints[:jsSurfaceMaxEndpoints]
			}
			if len(allSecrets) > jsSurfaceMaxSecrets {
				allSecrets = allSecrets[:jsSurfaceMaxSecrets]
			}
			if len(allMaps) > jsSurfaceMaxSourceMaps {
				allMaps = allMaps[:jsSurfaceMaxSourceMaps]
			}
			if len(allBase) > jsSurfaceMaxBaseURLs {
				allBase = allBase[:jsSurfaceMaxBaseURLs]
			}

			candidates := make([]map[string]any, 0, 2)
			if len(allEndpoints) > 0 {
				candidates = append(candidates, map[string]any{
					"risk_area": "route_discovery",
					"surface":   entry.URL,
					"reason":    fmt.Sprintf("js_surface extracted %d unique endpoints from %d script bodies; request them before closing route discovery", len(allEndpoints), len(work)),
				})
			}
			if len(allSecrets) > 0 {
				candidates = append(candidates, map[string]any{
					"risk_area": "secrets_leakage",
					"surface":   entry.URL,
					"reason":    fmt.Sprintf("js_surface found %d secret-shaped literals; verify each one is live before reporting", len(allSecrets)),
				})
			}

			return jsonResult(map[string]any{
				"entry": map[string]any{
					"url": entry.URL, "status": entry.Status, "content_type": entry.ContentType,
					"bytes": entry.BodyBytes, "sha256": entry.BodySHA256,
				},
				"scripts":             scriptSummaries,
				"endpoints":           allEndpoints,
				"secrets":             allSecrets,
				"source_maps":         allMaps,
				"base_urls":           allBase,
				"skipped_scripts":     skipped,
				"errors":              errs,
				"coverage_candidates": candidates,
				"note":                "Static extraction: endpoints and secret-shaped strings are candidates, not findings. A secret must be confirmed live and scoped before reporting; an endpoint must be requested to observe behaviour.",
			})
		})
}
