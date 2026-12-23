package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

type graphQLAuditInput struct {
	URL          string            `json:"url"`
	Identity     string            `json:"identity"`
	Headers      map[string]string `json:"headers"`
	Checks       []string          `json:"checks"`
	TimeoutMS    int               `json:"timeout_ms"`
	MaxBodyBytes int64             `json:"max_body_bytes"`
}

type graphQLAuditOutput struct {
	URL      string        `json:"url"`
	Checks   []string      `json:"checks"`
	Findings []toolFinding `json:"findings"`
	Note     string        `json:"note"`
}

func (t *ToolSet) graphQLAudit() actool.CoreTool {
	return writeTool("graphql_audit",
		"Run bounded GraphQL exposure checks against one endpoint: introspection, GraphiQL/Playground, GET mutations, field suggestions, tracing and a small alias-overloading probe. Each result is a lead, not a finding until a response proves impact. It uses the same recording proxy, target gate and named identity as http_request.",
		obj(map[string]any{
			"url":            str("GraphQL endpoint URL, for example https://app.example.com/graphql"),
			"identity":       str("optional named HTTP identity from http_identity/http_login"),
			"headers":        map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "extra headers such as Authorization"},
			"checks":         map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []any{"introspection", "graphiql", "get_mutation", "field_suggestion", "trace", "alias_bomb"}}, "description": "checks to run; default all"},
			"timeout_ms":     intp("per-request timeout; default 15000, max 60000"),
			"max_body_bytes": intp("maximum response body bytes per request; default 1048576"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a graphQLAuditInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			out, err := t.runGraphQLAudit(ctx, a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			env := toolEnvelope{OK: true, Summary: fmt.Sprintf("GraphQL audit: %d finding(s)", len(out.Findings)), Findings: out.Findings, Raw: out.Note}
			if len(out.Findings) > 0 {
				env.Vars = map[string]string{"GRAPHQL_URL": out.URL}
			}
			return toolResult(env)
		})
}

func (t *ToolSet) runGraphQLAudit(ctx context.Context, a graphQLAuditInput) (*graphQLAuditOutput, error) {
	a.URL = strings.TrimSpace(a.URL)
	if a.URL == "" {
		return nil, fmt.Errorf("url is required")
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
	headers, cookies, err := t.resolveWebIdentityFor(ctx, a.Identity, a.URL, a.Headers, nil)
	if err != nil {
		return nil, err
	}
	out := &graphQLAuditOutput{
		URL: a.URL, Checks: a.Checks, Note: "GraphQL checks are configuration leads; replay the returned request and show a concrete data or authorization impact before reporting a finding.",
	}
	if len(a.Checks) == 0 {
		a.Checks = []string{"introspection", "graphiql", "get_mutation", "field_suggestion", "trace", "alias_bomb"}
	}
	for _, check := range a.Checks {
		check = strings.ToLower(strings.TrimSpace(check))
		if check == "" {
			continue
		}
		var finding *toolFinding
		switch check {
		case "introspection":
			finding = t.graphQLIntrospection(ctx, a.URL, headers, cookies, timeout, maxBody)
		case "graphiql":
			finding = t.graphQLGraphiQL(ctx, a.URL, headers, cookies, timeout, maxBody)
		case "get_mutation":
			finding = t.graphQLGetMutation(ctx, a.URL, headers, cookies, timeout, maxBody)
		case "field_suggestion":
			finding = t.graphQLFieldSuggestion(ctx, a.URL, headers, cookies, timeout, maxBody)
		case "trace":
			finding = t.graphQLTrace(ctx, a.URL, headers, cookies, timeout, maxBody)
		case "alias_bomb":
			finding = t.graphQLAliasBomb(ctx, a.URL, headers, cookies, timeout, maxBody)
		}
		if finding != nil {
			out.Findings = append(out.Findings, *finding)
		}
	}
	return out, nil
}

func (t *ToolSet) graphQLPost(ctx context.Context, endpoint string, headers, cookies map[string]string, timeout time.Duration, maxBody int64, query string) (*webResponse, error) {
	body, _ := json.Marshal(map[string]string{"query": query})
	h := webToolMergeStringMap(headers, map[string]string{"Content-Type": "application/json", "Accept": "application/json"})
	return t.executeWebRequest(ctx, "graphql_audit", webRequestSpec{
		URL: endpoint, Method: http.MethodPost, Headers: h, Cookies: cookies, Body: string(body), Timeout: timeout, MaxBody: maxBody,
	})
}

func (t *ToolSet) graphQLIntrospection(ctx context.Context, endpoint string, headers, cookies map[string]string, timeout time.Duration, maxBody int64) *toolFinding {
	resp, err := t.graphQLPost(ctx, endpoint, headers, cookies, timeout, maxBody, "query { __schema { queryType { name } } }")
	if err != nil || resp.Status < 200 || resp.Status >= 300 {
		return nil
	}
	if strings.Contains(resp.Body, "__schema") || strings.Contains(resp.Body, "__type") {
		return &toolFinding{
			Title: "GraphQL introspection is enabled", Severity: "high",
			Detail:   "The endpoint returned schema information; this can expose types, fields and mutation names.",
			Response: map[string]any{"status": resp.Status, "body_sha256": resp.BodySHA256},
		}
	}
	return nil
}

func (t *ToolSet) graphQLGraphiQL(ctx context.Context, endpoint string, headers, cookies map[string]string, timeout time.Duration, maxBody int64) *toolFinding {
	resp, err := t.executeWebRequest(ctx, "graphql_audit", webRequestSpec{URL: endpoint, Method: http.MethodGet, Headers: headers, Cookies: cookies, Timeout: timeout, MaxBody: maxBody})
	if err != nil || resp.Status < 200 || resp.Status >= 300 {
		return nil
	}
	low := strings.ToLower(resp.Body)
	if strings.Contains(low, "graphiql") || strings.Contains(low, "graphql playground") || strings.Contains(low, "playground") {
		return &toolFinding{
			Title: "GraphQL IDE/Playground is exposed", Severity: "low",
			Detail:   "The endpoint serves an interactive GraphQL UI; restrict it to trusted operators.",
			Response: map[string]any{"status": resp.Status, "body_sha256": resp.BodySHA256},
		}
	}
	return nil
}

func (t *ToolSet) graphQLGetMutation(ctx context.Context, endpoint string, headers, cookies map[string]string, timeout time.Duration, maxBody int64) *toolFinding {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil
	}
	q := u.Query()
	q.Set("query", "mutation { __typename }")
	u.RawQuery = q.Encode()
	resp, err := t.executeWebRequest(ctx, "graphql_audit", webRequestSpec{URL: u.String(), Method: http.MethodGet, Headers: headers, Cookies: cookies, Timeout: timeout, MaxBody: maxBody})
	if err != nil || resp.Status < 200 || resp.Status >= 300 {
		return nil
	}
	if strings.Contains(resp.Body, "\"data\"") && !strings.Contains(resp.Body, "\"errors\"") {
		return &toolFinding{
			Title: "GraphQL mutations are accepted over GET", Severity: "medium",
			Detail:   "A GET request returned data for a mutation; this weakens CSRF protections around state-changing operations.",
			Request:  map[string]any{"method": "GET", "url": u.String()},
			Response: map[string]any{"status": resp.Status, "body_sha256": resp.BodySHA256},
		}
	}
	return nil
}

func (t *ToolSet) graphQLFieldSuggestion(ctx context.Context, endpoint string, headers, cookies map[string]string, timeout time.Duration, maxBody int64) *toolFinding {
	resp, err := t.graphQLPost(ctx, endpoint, headers, cookies, timeout, maxBody, "query { __typename __artex_unknown_field }")
	if err != nil || resp.Status < 200 || resp.Status >= 300 {
		return nil
	}
	if strings.Contains(strings.ToLower(resp.Body), "did you mean") || strings.Contains(resp.Body, "suggestions") {
		return &toolFinding{
			Title: "GraphQL field suggestions are enabled", Severity: "info",
			Detail:   "Error responses suggest valid field names, which helps enumerate the schema.",
			Response: map[string]any{"status": resp.Status, "body_sha256": resp.BodySHA256},
		}
	}
	return nil
}

func (t *ToolSet) graphQLTrace(ctx context.Context, endpoint string, headers, cookies map[string]string, timeout time.Duration, maxBody int64) *toolFinding {
	resp, err := t.graphQLPost(ctx, endpoint, headers, cookies, timeout, maxBody, "query { __typename @aa@aa@aa@aa@aa@aa@aa@aa@aa@aa }")
	if err != nil || resp.Status < 200 || resp.Status >= 300 {
		return nil
	}
	low := strings.ToLower(resp.Body)
	if strings.Contains(low, "tracing") || strings.Contains(low, "extensions") {
		return &toolFinding{
			Title: "GraphQL tracing/debug extensions are exposed", Severity: "low",
			Detail:   "The response includes tracing or extensions data; remove it from production responses.",
			Response: map[string]any{"status": resp.Status, "body_sha256": resp.BodySHA256},
		}
	}
	return nil
}

func (t *ToolSet) graphQLAliasBomb(ctx context.Context, endpoint string, headers, cookies map[string]string, timeout time.Duration, maxBody int64) *toolFinding {
	aliases := make([]string, 0, 20)
	for i := 0; i < 20; i++ {
		aliases = append(aliases, fmt.Sprintf("a%d: __typename", i))
	}
	query := "query { " + strings.Join(aliases, " ") + " }"
	resp, err := t.graphQLPost(ctx, endpoint, headers, cookies, timeout, maxBody, query)
	if err != nil || resp.Status < 200 || resp.Status >= 300 {
		return nil
	}
	if strings.Contains(resp.Body, "\"data\"") && !strings.Contains(resp.Body, "\"errors\"") {
		return &toolFinding{
			Title: "GraphQL accepts a 20-field alias batch", Severity: "medium",
			Detail:   "A bounded alias batch was accepted; this is a DoS lead, not proof of impact.",
			Response: map[string]any{"status": resp.Status, "body_sha256": resp.BodySHA256},
		}
	}
	return nil
}
