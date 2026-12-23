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

type oauthProbeInput struct {
	AuthorizeURL string            `json:"authorize_url"`
	RedirectURI  string            `json:"redirect_uri"`
	ClientID     string            `json:"client_id"`
	Scope        string            `json:"scope"`
	State        string            `json:"state"`
	ExpectPKCE   bool              `json:"expect_pkce"`
	Identity     string            `json:"identity"`
	Headers      map[string]string `json:"headers"`
	TimeoutMS    int               `json:"timeout_ms"`
}

type oauthObservation struct {
	Name     string         `json:"name"`
	Variant  string         `json:"variant"`
	Status   int            `json:"status"`
	Location string         `json:"location,omitempty"`
	Accepted bool           `json:"accepted"`
	Request  map[string]any `json:"request,omitempty"`
}

func (t *ToolSet) oauthProbe() actool.CoreTool {
	return writeTool("oauth_probe",
		"Probe one OAuth/OIDC authorize endpoint for the highest-value configuration mistakes: redirect_uri that accepts another host/path, state that is not required, and PKCE that can be dropped. It sends GET requests without following the redirect, so no authorization code is redeemed. A redirect is a lead; prove it with a browser or a second request that reaches the attacker-controlled callback.",
		obj(map[string]any{
			"authorize_url": str("full authorize endpoint URL including client_id/response_type/scope as needed"),
			"redirect_uri":  str("the client's registered redirect_uri"),
			"client_id":     str("optional client_id to set if absent from authorize_url"),
			"scope":         str("optional scope to set if absent from authorize_url"),
			"state":         str("optional state value; default artex_state"),
			"expect_pkce":   map[string]any{"type": "boolean", "description": "test whether removing code_challenge is accepted"},
			"identity":      str("optional named HTTP identity from http_identity/http_login"),
			"headers":       map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"timeout_ms":    intp("per-request timeout; default 15000, max 60000"),
		}, "authorize_url", "redirect_uri"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a oauthProbeInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			out, err := t.runOAuthProbe(ctx, a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return toolResult(toolEnvelope{
				OK: true, Summary: fmt.Sprintf("OAuth probe: %d observation(s), %d issue(s)", len(out.Observations), len(out.Findings)),
				Findings: out.Findings, Vars: map[string]string{"OAUTH_AUTHORIZE_URL": a.AuthorizeURL},
				Raw: "Redirect locations are observations; confirm the callback is actually reachable and the code/token is issued.",
			})
		})
}

type oauthProbeOutput struct {
	Observations []oauthObservation `json:"observations"`
	Findings     []toolFinding      `json:"findings"`
}

func (t *ToolSet) runOAuthProbe(ctx context.Context, a oauthProbeInput) (*oauthProbeOutput, error) {
	a.AuthorizeURL = strings.TrimSpace(a.AuthorizeURL)
	a.RedirectURI = strings.TrimSpace(a.RedirectURI)
	if a.AuthorizeURL == "" {
		return nil, fmt.Errorf("authorize_url is required")
	}
	if a.RedirectURI == "" {
		return nil, fmt.Errorf("redirect_uri is required")
	}
	if a.State == "" {
		a.State = "artex_state"
	}
	timeout := time.Duration(a.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = webToolDefaultTimeout
	}
	if timeout > webToolMaxTimeout {
		timeout = webToolMaxTimeout
	}
	headers, cookies, err := t.resolveWebIdentityFor(ctx, a.Identity, a.AuthorizeURL, a.Headers, nil)
	if err != nil {
		return nil, err
	}
	out := &oauthProbeOutput{}
	base, err := url.Parse(a.AuthorizeURL)
	if err != nil {
		return nil, fmt.Errorf("authorize_url: %w", err)
	}
	q := base.Query()
	if a.ClientID != "" && q.Get("client_id") == "" {
		q.Set("client_id", a.ClientID)
	}
	if a.Scope != "" && q.Get("scope") == "" {
		q.Set("scope", a.Scope)
	}
	q.Set("redirect_uri", a.RedirectURI)
	q.Set("state", a.State)
	base.RawQuery = q.Encode()

	baseline, err := t.oauthRequest(ctx, base.String(), headers, cookies, timeout)
	if err != nil {
		return nil, err
	}
	out.Observations = append(out.Observations, oauthObservation{Name: "baseline", Variant: "exact redirect_uri", Status: baseline.Status, Location: oauthLocation(baseline), Accepted: oauthRedirectAccepted(baseline)})
	if !oauthRedirectAccepted(baseline) {
		// If the exact redirect is rejected, the endpoint is not a useful
		// baseline; still test the variants so a different accepted path is visible.
		out.Observations[0].Accepted = false
	}

	baseHost := oauthLocationHost(a.AuthorizeURL)
	variants := []struct {
		name, variant, redirect string
	}{
		{"redirect_path_extension", "same host, different path", oauthRedirectVariant(a.RedirectURI, "path")},
		{"redirect_suffix", "suffix host", oauthRedirectVariant(a.RedirectURI, "suffix")},
		{"redirect_userinfo", "userinfo host", oauthRedirectVariant(a.RedirectURI, "userinfo")},
		{"redirect_http", "http downgrade", oauthRedirectVariant(a.RedirectURI, "http")},
	}
	for _, v := range variants {
		u := *base
		uv := u.Query()
		uv.Set("redirect_uri", v.redirect)
		u.RawQuery = uv.Encode()
		resp, err := t.oauthRequest(ctx, u.String(), headers, cookies, timeout)
		if err != nil {
			continue
		}
		loc := oauthLocation(resp)
		accepted := oauthRedirectAccepted(resp) && oauthLocationHost(loc) != "" && oauthLocationHost(loc) != baseHost
		out.Observations = append(out.Observations, oauthObservation{Name: v.name, Variant: v.variant, Status: resp.Status, Location: loc, Accepted: accepted, Request: map[string]any{"redirect_uri": v.redirect}})
		if accepted {
			out.Findings = append(out.Findings, toolFinding{
				Title: "OAuth redirect_uri accepts another origin", Severity: "high",
				Detail:   "The authorize endpoint redirected to " + loc + " for an unregistered redirect_uri variant (" + v.variant + "). Confirm the callback receives a code/token.",
				Request:  map[string]any{"authorize_url": u.String(), "redirect_uri": v.redirect},
				Response: map[string]any{"status": resp.Status, "location": loc},
			})
		}
	}

	// state missing: a server that still issues a code/token is a CSRF lead.
	u := *base
	uv := u.Query()
	uv.Del("state")
	u.RawQuery = uv.Encode()
	resp, err := t.oauthRequest(ctx, u.String(), headers, cookies, timeout)
	if err == nil {
		out.Observations = append(out.Observations, oauthObservation{Name: "state_missing", Variant: "no state", Status: resp.Status, Location: oauthLocation(resp), Accepted: oauthRedirectAccepted(resp)})
		if oauthRedirectAccepted(resp) && oauthLocationHasGrant(oauthLocation(resp)) {
			out.Findings = append(out.Findings, toolFinding{
				Title: "OAuth state parameter is not required", Severity: "medium",
				Detail:   "The authorize endpoint returned a redirect with a grant after state was removed; this is a CSRF lead.",
				Response: map[string]any{"status": resp.Status, "location": oauthLocation(resp)},
			})
		}
	}

	if a.ExpectPKCE {
		u = *base
		uv = u.Query()
		uv.Del("code_challenge")
		uv.Del("code_challenge_method")
		u.RawQuery = uv.Encode()
		resp, err = t.oauthRequest(ctx, u.String(), headers, cookies, timeout)
		if err == nil {
			out.Observations = append(out.Observations, oauthObservation{Name: "pkce_missing", Variant: "no code_challenge", Status: resp.Status, Location: oauthLocation(resp), Accepted: oauthRedirectAccepted(resp)})
			if oauthRedirectAccepted(resp) && oauthLocationHasGrant(oauthLocation(resp)) {
				out.Findings = append(out.Findings, toolFinding{
					Title: "OAuth PKCE can be omitted", Severity: "medium",
					Detail:   "The authorize endpoint returned a grant without code_challenge; confirm the token endpoint also accepts the exchange without a verifier.",
					Response: map[string]any{"status": resp.Status, "location": oauthLocation(resp)},
				})
			}
		}
	}
	return out, nil
}

func (t *ToolSet) oauthRequest(ctx context.Context, rawURL string, headers, cookies map[string]string, timeout time.Duration) (*webResponse, error) {
	return t.executeWebRequest(ctx, "oauth_probe", webRequestSpec{
		URL: rawURL, Method: http.MethodGet, Headers: headers, Cookies: cookies,
		FollowRedirects: false, Timeout: timeout, MaxBody: webToolDefaultMaxBody,
	})
}

func oauthRedirectAccepted(resp *webResponse) bool {
	if resp == nil {
		return false
	}
	return resp.Status >= 300 && resp.Status < 400 && oauthLocation(resp) != ""
}

func oauthLocation(resp *webResponse) string {
	if resp == nil {
		return ""
	}
	if loc := strings.TrimSpace(resp.Headers["Location"]); loc != "" {
		return loc
	}
	if len(resp.Redirects) > 0 {
		return resp.Redirects[len(resp.Redirects)-1]
	}
	return ""
}

func oauthLocationHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func oauthLocationHasGrant(loc string) bool {
	low := strings.ToLower(loc)
	return strings.Contains(low, "code=") || strings.Contains(low, "token=") || strings.Contains(low, "id_token=")
}

func oauthRedirectVariant(redirect, kind string) string {
	u, err := url.Parse(redirect)
	if err != nil || u.Host == "" {
		return redirect
	}
	switch kind {
	case "path":
		u.Path = strings.TrimRight(u.Path, "/") + "/artex-callback"
		return u.String()
	case "suffix":
		u.Host = u.Host + ".evil.example"
		return u.String()
	case "userinfo":
		return u.Scheme + "://" + u.Host + "@evil.example" + u.Path
	case "http":
		u.Scheme = "http"
		return u.String()
	default:
		return redirect
	}
}
