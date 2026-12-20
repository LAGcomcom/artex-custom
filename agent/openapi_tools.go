package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"gopkg.in/yaml.v3"
)

// openapi_ingest turns an API description into the exact list of operations,
// parameters and auth requirements the worker must cover. Parsing is pure; the
// tool handler only adds fetching/reading. Every operation becomes a coverage
// candidate, never a finding.
const (
	openAPIDefaultMaxBytes = 2 << 20
	openAPIMaxBytes        = 10 << 20
	openAPIMaxOperations   = 300
	openAPIMaxCandidates   = 600
)

type openAPIParameter struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Type     string `json:"type,omitempty"`
	Format   string `json:"format,omitempty"`
	Required bool   `json:"required,omitempty"`
}

type openAPIRequestBody struct {
	ContentTypes []string          `json:"content_types,omitempty"`
	Properties   map[string]string `json:"properties,omitempty"`
}

type openAPIOperation struct {
	Method         string              `json:"method"`
	Path           string              `json:"path"`
	OperationID    string              `json:"operation_id,omitempty"`
	Summary        string              `json:"summary,omitempty"`
	Tags           []string            `json:"tags,omitempty"`
	AuthRequired   bool                `json:"auth_required"`
	Security       []string            `json:"security,omitempty"`
	Parameters     []openAPIParameter  `json:"parameters,omitempty"`
	RequestBody    *openAPIRequestBody `json:"request_body,omitempty"`
	RiskCandidates []string            `json:"risk_candidates,omitempty"`
}

type openAPISurface struct {
	Format          string                    `json:"format"`
	Title           string                    `json:"title,omitempty"`
	Version         string                    `json:"version,omitempty"`
	Servers         []string                  `json:"servers,omitempty"`
	SecuritySchemes map[string]map[string]any `json:"security_schemes,omitempty"`
	Operations      []openAPIOperation        `json:"operations"`
	Counts          map[string]int            `json:"counts"`
}

var openAPIMethods = []string{"get", "post", "put", "patch", "delete", "head", "options", "trace"}

// parseOpenAPISurface accepts JSON or YAML and understands both OpenAPI 3.x and
// Swagger 2.0. Local $refs are resolved for parameters and request bodies; a
// remote or cyclic ref is left as-is instead of failing the whole document.
func parseOpenAPISurface(raw []byte, source string) (*openAPISurface, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty document")
	}
	var root map[string]any
	if trimmed[0] == '{' || trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &root); err != nil {
			return nil, fmt.Errorf("invalid JSON: %w", err)
		}
	} else {
		var generic any
		if err := yaml.Unmarshal(trimmed, &generic); err != nil {
			return nil, fmt.Errorf("invalid YAML: %w", err)
		}
		root = openAPIMap(generic)
	}
	if root == nil {
		return nil, fmt.Errorf("document root is not an object")
	}
	paths := openAPIMap(root["paths"])
	if paths == nil {
		return nil, fmt.Errorf("not an OpenAPI document: paths is missing")
	}

	out := &openAPISurface{
		Format:          "openapi-3",
		SecuritySchemes: map[string]map[string]any{},
		Counts:          map[string]int{},
	}
	if v := openAPIString(root["openapi"]); v != "" {
		out.Format = "openapi-3"
	} else if v := openAPIString(root["swagger"]); v != "" {
		out.Format = "swagger-2"
	}
	if info := openAPIMap(root["info"]); info != nil {
		out.Title = openAPIString(info["title"])
		out.Version = openAPIString(info["version"])
	}
	out.Servers = openAPIServers(root, out.Format)
	out.SecuritySchemes = openAPISecuritySchemes(root)

	globalSecurity := openAPISecurityNames(root["security"])
	pathKeys := make([]string, 0, len(paths))
	for p := range paths {
		pathKeys = append(pathKeys, p)
	}
	sort.Strings(pathKeys)
	for _, p := range pathKeys {
		item := openAPIMap(paths[p])
		if item == nil {
			continue
		}
		for _, method := range openAPIMethods {
			op := openAPIMap(item[method])
			if op == nil {
				continue
			}
			operation := openAPIOperation{
				Method:      strings.ToUpper(method),
				Path:        p,
				OperationID: openAPIString(op["operationId"]),
				Summary:     openAPIString(op["summary"]),
			}
			for _, tag := range openAPIStrings(op["tags"]) {
				operation.Tags = append(operation.Tags, tag)
			}
			security := openAPISecurityNames(op["security"])
			if security == nil {
				security = globalSecurity
			}
			operation.Security = security
			operation.AuthRequired = len(security) > 0
			params, body := openAPIParameters(root, item, op)
			operation.Parameters = params
			operation.RequestBody = body
			operation.RiskCandidates = openAPIRiskCandidates(operation)
			out.Operations = append(out.Operations, operation)
			if len(out.Operations) >= openAPIMaxOperations {
				break
			}
		}
		if len(out.Operations) >= openAPIMaxOperations {
			break
		}
	}
	out.Counts = map[string]int{
		"operations": len(out.Operations),
		"parameters": openAPICountParameters(out.Operations),
		"paths":      len(pathKeys),
	}
	return out, nil
}

func openAPIMap(v any) map[string]any {
	switch m := v.(type) {
	case map[string]any:
		return m
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, val := range m {
			out[fmt.Sprint(k)] = val
		}
		return out
	default:
		return nil
	}
}

func openAPISlice(v any) []any {
	switch s := v.(type) {
	case []any:
		return s
	case []string:
		out := make([]any, 0, len(s))
		for _, x := range s {
			out = append(out, x)
		}
		return out
	default:
		return nil
	}
}

func openAPIString(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func openAPIBool(v any) bool {
	b, _ := v.(bool)
	return b
}

func openAPIStrings(v any) []string {
	var out []string
	for _, x := range openAPISlice(v) {
		if s := openAPIString(x); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func openAPIServers(root map[string]any, format string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimRight(strings.TrimSpace(s), "/")
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if servers := openAPISlice(root["servers"]); servers != nil {
		for _, raw := range servers {
			m := openAPIMap(raw)
			if m != nil {
				add(openAPIString(m["url"]))
			}
		}
	}
	if format == "swagger-2" {
		host := openAPIString(root["host"])
		basePath := openAPIString(root["basePath"])
		schemes := openAPIStrings(root["schemes"])
		if host != "" {
			if len(schemes) == 0 {
				schemes = []string{"https"}
			}
			for _, scheme := range schemes {
				add(scheme + "://" + host + basePath)
			}
		} else if basePath != "" {
			add(basePath)
		}
	}
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

func openAPISecuritySchemes(root map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	var src map[string]any
	if components := openAPIMap(root["components"]); components != nil {
		src = openAPIMap(components["securitySchemes"])
	}
	if src == nil {
		src = openAPIMap(root["securityDefinitions"])
	}
	keys := make([]string, 0, len(src))
	for k := range src {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, name := range keys {
		m := openAPIMap(src[name])
		if m == nil {
			continue
		}
		item := map[string]any{}
		for _, field := range []string{"type", "scheme", "in", "name", "bearerFormat", "description"} {
			if v := openAPIString(m[field]); v != "" {
				item[field] = v
			}
		}
		out[name] = item
	}
	return out
}

func openAPISecurityNames(v any) []string {
	var out []string
	for _, raw := range openAPISlice(v) {
		m := openAPIMap(raw)
		if m == nil {
			continue
		}
		for name := range m {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func openAPIResolveRef(root map[string]any, ref string) map[string]any {
	if !strings.HasPrefix(ref, "#/") {
		return nil
	}
	var cur any = root
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		m := openAPIMap(cur)
		if m == nil {
			return nil
		}
		cur = m[part]
	}
	return openAPIMap(cur)
}

func openAPIParameters(root map[string]any, pathItem, op map[string]any) ([]openAPIParameter, *openAPIRequestBody) {
	var params []openAPIParameter
	var body openAPIRequestBody
	bodySeen := false

	addParam := func(raw any) {
		m := openAPIMap(raw)
		if m == nil {
			return
		}
		if ref := openAPIString(m["$ref"]); ref != "" {
			m = openAPIResolveRef(root, ref)
			if m == nil {
				return
			}
		}
		in := openAPIString(m["in"])
		name := openAPIString(m["name"])
		schema := openAPIMap(m["schema"])
		if schema != nil {
			if ref := openAPIString(schema["$ref"]); ref != "" {
				if resolved := openAPIResolveRef(root, ref); resolved != nil {
					schema = resolved
				}
			}
		}
		typ, format := openAPISchemaType(schema, m)
		switch in {
		case "body":
			bodySeen = true
			body.ContentTypes = openAPIAppendUnique(body.ContentTypes, "application/json")
			for k, v := range openAPISchemaProperties(root, schema, 0) {
				if body.Properties == nil {
					body.Properties = map[string]string{}
				}
				body.Properties[k] = v
			}
		case "formData":
			bodySeen = true
			ct := "application/x-www-form-urlencoded"
			if typ == "file" || strings.Contains(format, "binary") {
				ct = "multipart/form-data"
			}
			body.ContentTypes = openAPIAppendUnique(body.ContentTypes, ct)
			if body.Properties == nil {
				body.Properties = map[string]string{}
			}
			body.Properties[name] = openAPITypeLabel(typ, format)
		default:
			params = append(params, openAPIParameter{
				Name: name, In: in, Type: typ, Format: format,
				Required: openAPIBool(m["required"]),
			})
		}
	}
	for _, raw := range openAPISlice(pathItem["parameters"]) {
		addParam(raw)
	}
	for _, raw := range openAPISlice(op["parameters"]) {
		addParam(raw)
	}
	if rb := openAPIMap(op["requestBody"]); rb != nil {
		if ref := openAPIString(rb["$ref"]); ref != "" {
			rb = openAPIResolveRef(root, ref)
		}
		if rb != nil {
			bodySeen = true
			content := openAPIMap(rb["content"])
			for ct, mediaRaw := range content {
				body.ContentTypes = openAPIAppendUnique(body.ContentTypes, ct)
				media := openAPIMap(mediaRaw)
				if media == nil {
					continue
				}
				schema := openAPIMap(media["schema"])
				for k, v := range openAPISchemaProperties(root, schema, 0) {
					if body.Properties == nil {
						body.Properties = map[string]string{}
					}
					body.Properties[k] = v
				}
			}
		}
	}
	if bodySeen {
		return params, &body
	}
	return params, nil
}

func openAPISchemaType(schema, fallback map[string]any) (string, string) {
	typ := ""
	format := ""
	if schema != nil {
		typ = openAPIString(schema["type"])
		format = openAPIString(schema["format"])
	}
	if typ == "" && fallback != nil {
		typ = openAPIString(fallback["type"])
		format = openAPIString(fallback["format"])
	}
	return typ, format
}

func openAPITypeLabel(typ, format string) string {
	if typ == "" && format == "" {
		return "unknown"
	}
	if format != "" {
		return typ + ":" + format
	}
	return typ
}

// openAPISchemaProperties resolves a schema (including a local $ref and one
// array level) into property name -> type label. Depth stops self-referencing
// models from recursing forever.
func openAPISchemaProperties(root map[string]any, schema map[string]any, depth int) map[string]string {
	out := map[string]string{}
	if schema == nil || depth > 4 {
		return out
	}
	if ref := openAPIString(schema["$ref"]); ref != "" {
		resolved := openAPIResolveRef(root, ref)
		if resolved == nil {
			return out
		}
		schema = resolved
	}
	if typ := openAPIString(schema["type"]); typ == "array" {
		return openAPISchemaProperties(root, openAPIMap(schema["items"]), depth+1)
	}
	for name, raw := range openAPIMap(schema["properties"]) {
		pm := openAPIMap(raw)
		if pm == nil {
			out[name] = "unknown"
			continue
		}
		if ref := openAPIString(pm["$ref"]); ref != "" {
			if resolved := openAPIResolveRef(root, ref); resolved != nil {
				pm = resolved
			}
		}
		typ, format := openAPISchemaType(pm, nil)
		out[name] = openAPITypeLabel(typ, format)
	}
	return out
}

func openAPIAppendUnique(list []string, v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func openAPICountParameters(ops []openAPIOperation) int {
	n := 0
	for _, op := range ops {
		n += len(op.Parameters)
	}
	return n
}

var (
	reOpenAPIIDName       = regexp.MustCompile(`(?i)(^id$|_id$|[a-z]id$|uuid|guid)`)
	reOpenAPIURLName      = regexp.MustCompile(`(?i)(url|uri|link|src|dest|target|host|endpoint|webhook|proxy)`)
	reOpenAPIRedirectName = regexp.MustCompile(`(?i)(redirect|return|next|continue|callback)`)
	reOpenAPIMoneyName    = regexp.MustCompile(`(?i)(amount|price|quantity|total|balance|coupon|discount|credit)`)
)

func openAPIRiskCandidates(op openAPIOperation) []string {
	out := []string{"route_discovery"}
	add := func(v string) {
		for _, x := range out {
			if x == v {
				return
			}
		}
		out = append(out, v)
	}
	if op.AuthRequired {
		add("authn_authz")
	}
	for _, p := range op.Parameters {
		name := p.Name
		if reOpenAPIIDName.MatchString(name) {
			add("idor_bola")
		}
		if reOpenAPIURLName.MatchString(name) {
			add("ssrf")
		}
		if reOpenAPIRedirectName.MatchString(name) {
			add("open_redirect")
		}
		if strings.Contains(strings.ToLower(p.Type), "file") || strings.Contains(p.Format, "binary") {
			add("file_upload")
		}
		if p.Type == "string" {
			add("injection")
		}
	}
	if op.RequestBody != nil {
		for _, ct := range op.RequestBody.ContentTypes {
			if strings.Contains(strings.ToLower(ct), "multipart") {
				add("file_upload")
			}
		}
		for name, typ := range op.RequestBody.Properties {
			if reOpenAPIIDName.MatchString(name) {
				add("idor_bola")
			}
			if reOpenAPIURLName.MatchString(name) {
				add("ssrf")
			}
			if reOpenAPIMoneyName.MatchString(name) {
				add("business_logic")
			}
			if strings.Contains(strings.ToLower(typ), "binary") {
				add("file_upload")
			}
			if strings.HasPrefix(typ, "string") {
				add("injection")
			}
		}
	}
	return out
}

func (t *ToolSet) openAPIIngest() actool.CoreTool {
	const name = "openapi_ingest"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Ingest an OpenAPI 3.x or Swagger 2.0 document (JSON or YAML) from a URL or a local file and turn it into a deterministic operation list. " +
			"Returns every path/method with parameters, request-body fields, auth requirements, security schemes, servers and per-operation risk candidates (route_discovery/authn_authz/idor_bola/ssrf/open_redirect/file_upload/injection/business_logic). " +
			"Use it before testing an API: it replaces guessing routes from prose and gives each operation a coverage surface. Candidates are test plans, not findings; request each operation and observe behaviour.",
		Schema: obj(map[string]any{
			"url":        str("absolute http:// or https:// URL of the OpenAPI/Swagger document"),
			"path":       str("local path of the document, relative to your working directory; use instead of url"),
			"identity":   str("optional named HTTP identity from http_identity/http_login for a protected spec URL"),
			"max_bytes":  intp("maximum document bytes; default 2097152, max 10485760"),
			"timeout_ms": intp("request timeout in milliseconds for url; default 15000, max 60000"),
		}),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				URL       string `json:"url"`
				Path      string `json:"path"`
				Identity  string `json:"identity"`
				MaxBytes  int64  `json:"max_bytes"`
				TimeoutMS int    `json:"timeout_ms"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			a.URL, a.Path = strings.TrimSpace(a.URL), strings.TrimSpace(a.Path)
			if a.URL == "" && a.Path == "" {
				return actool.Errorf("url or path is required"), nil
			}
			maxBytes := a.MaxBytes
			if maxBytes <= 0 {
				maxBytes = openAPIDefaultMaxBytes
			}
			if maxBytes > openAPIMaxBytes {
				maxBytes = openAPIMaxBytes
			}
			var raw []byte
			source := a.URL
			if a.URL != "" {
				headers, cookies, ierr := t.resolveWebIdentityFor(ctx, a.Identity, a.URL, nil, nil)
				if ierr != nil {
					return actool.Errorf(ierr.Error()), nil
				}
				resp, err := t.executeWebRequest(ctx, "openapi_ingest", webRequestSpec{
					URL: a.URL, Headers: headers, Cookies: cookies,
					FollowRedirects: true, Timeout: time.Duration(a.TimeoutMS) * time.Millisecond, MaxBody: maxBytes,
				})
				if err != nil {
					return actool.Errorf("fetch: " + err.Error()), nil
				}
				raw = []byte(resp.Body)
			} else {
				root := ""
				if tc != nil {
					root = tc.WorkingDir
				}
				f, err := openScanOutputInBase(t.workBase, root, a.Path)
				if err != nil {
					return actool.Errorf("open: " + err.Error()), nil
				}
				defer f.Close()
				data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
				if err != nil {
					return actool.Errorf("read: " + err.Error()), nil
				}
				if int64(len(data)) > maxBytes {
					return actool.Errorf("document exceeds max_bytes"), nil
				}
				raw = data
				source = a.Path
			}
			surface, err := parseOpenAPISurface(raw, source)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			candidates := make([]map[string]any, 0, len(surface.Operations)*2)
			for _, op := range surface.Operations {
				surfaceName := op.Method + " " + op.Path
				for _, risk := range op.RiskCandidates {
					if len(candidates) >= openAPIMaxCandidates {
						break
					}
					reason := "OpenAPI operation"
					if op.OperationID != "" {
						reason += " " + op.OperationID
					}
					if risk == "route_discovery" {
						reason += ": request and record the actual response"
					} else {
						reason += ": test " + risk + " on this operation"
					}
					candidates = append(candidates, map[string]any{
						"risk_area": risk, "surface": surfaceName, "reason": reason,
					})
				}
			}
			return jsonResult(map[string]any{
				"source": source, "format": surface.Format, "title": surface.Title, "version": surface.Version,
				"servers": surface.Servers, "security_schemes": surface.SecuritySchemes,
				"counts": surface.Counts, "operations": surface.Operations,
				"coverage_candidates": candidates,
				"note":                "Operation list and risk candidates are a test plan, not findings. Confirm each one with a real request and evidence.",
			})
		},
	})
}
