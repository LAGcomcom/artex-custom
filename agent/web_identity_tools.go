package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	actool "github.com/Autumn-27/norma/tool"
)

// Named HTTP identities: the missing state between http_request calls.
//
// http_request / authz_diff / param_probe are deliberately stateless primitives,
// but a Web engagement is not: a login produces cookies, an API returns a bearer
// token, and every later check has to carry them. Re-pasting that material into
// every call is slow, error-prone and loses the session when a run context rolls
// over. These tools store the material once per task (sealed at rest) and let the
// primitives reference it by name.

// resolveWebIdentityFor merges a named identity's headers/cookies into the
// request material. Explicit per-call values win over the identity, so a single
// request can override one header without losing the session.
//
// An identity may be bound to one origin (base_url). When it is, the identity is
// only usable for a request to that same scheme+host+effective-port origin: a
// session cookie or bearer token must never be sent to a different site just
// because a caller named the identity. An identity that legitimately spans sites
// simply leaves base_url empty.
func (t *ToolSet) resolveWebIdentityFor(ctx context.Context, name, targetURL string, headers, cookies map[string]string) (map[string]string, map[string]string, error) {
	if strings.TrimSpace(name) == "" {
		return headers, cookies, nil
	}
	taskID, err := t.campaignTaskID()
	if err != nil {
		return nil, nil, fmt.Errorf("http identity %q: %w", name, err)
	}
	it, err := t.ts.HTTPIdentities(taskID).Get(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	if err := checkIdentityOrigin(it.Name, it.BaseURL, targetURL); err != nil {
		return nil, nil, err
	}
	mergedHeaders := map[string]string{}
	for k, v := range it.Headers {
		mergedHeaders[k] = v
	}
	for k, v := range headers {
		mergedHeaders[k] = v
	}
	mergedCookies := map[string]string{}
	for k, v := range it.Cookies {
		mergedCookies[k] = v
	}
	for k, v := range cookies {
		mergedCookies[k] = v
	}
	return mergedHeaders, mergedCookies, nil
}

// normalizeOrigin returns a URL's origin in canonical form: lowercase
// scheme://host[:port], with the scheme's default port removed. The path,
// query, fragment and any user info are not part of an origin.
func normalizeOrigin(rawURL string) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", errors.New("URL is empty")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("parse %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%q is not an absolute http:// or https:// URL", rawURL)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", fmt.Errorf("%q has no host", rawURL)
	}
	port := u.Port()
	if port == "" {
		port = defaultOriginPort(scheme)
	}
	if port == defaultOriginPort(scheme) {
		return scheme + "://" + originHost(host), nil
	}
	return scheme + "://" + net.JoinHostPort(host, port), nil
}

func defaultOriginPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

// originHost brackets an IPv6 literal for a URL authority.
func originHost(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// sameOrigin reports whether two absolute URLs share scheme, host and effective
// port. Invalid or relative URLs never match, so a typo cannot turn into
// permission to send credentials somewhere.
func sameOrigin(a, b string) bool {
	oa, ea := normalizeOrigin(a)
	ob, eb := normalizeOrigin(b)
	return ea == nil && eb == nil && oa == ob
}

// checkIdentityOrigin enforces an identity's base_url binding. An empty
// base_url means the identity is not bound; any other value must be a valid
// absolute http(s) origin equal to the target's origin.
func checkIdentityOrigin(name, baseURL, targetURL string) error {
	base := strings.TrimSpace(baseURL)
	if base == "" {
		return nil
	}
	baseOrigin, err := normalizeOrigin(base)
	if err != nil {
		return fmt.Errorf("http identity %q has an invalid base_url %q: %w", name, baseURL, err)
	}
	targetOrigin, err := normalizeOrigin(targetURL)
	if err != nil {
		return fmt.Errorf("http identity %q cannot be sent to %q: %w", name, targetURL, err)
	}
	if baseOrigin != targetOrigin {
		return fmt.Errorf("identity %q is bound to %s, refusing to send it to %s", name, baseOrigin, targetOrigin)
	}
	return nil
}

func (t *ToolSet) httpIdentity() actool.CoreTool {
	return writeTool("http_identity",
		"Manage this task's named HTTP identities: a name -> {headers, cookies} set that http_request / authz_diff / param_probe can reference with their identity parameter instead of carrying Cookie/Authorization by hand. Use one identity per role (anon, user_a, admin) so the same session is reused across calls and a two-identity access-control diff stays consistent. Material is encrypted at rest. "+
			"Actions: save (create or merge), list (names and material_set only - the listing never opens the sealed material), get (full headers/cookies for one identity), delete. http_login creates/updates an identity for you after a successful login.",
		obj(map[string]any{
			"action":   map[string]any{"type": "string", "enum": []any{"save", "list", "get", "delete"}, "description": "operation to perform"},
			"name":     str("identity name, e.g. anon, user_a, admin (required for save/get/delete)"),
			"base_url": str("optional origin the identity is bound to, e.g. https://app.example.com; when set, the identity is only sent to that scheme+host+port and requests to any other origin fail (leave empty for an identity that spans sites)"),
			"headers":  map[string]any{"type": "object", "description": "headers such as Authorization or X-Api-Key; merged into an existing identity unless replace=true", "additionalProperties": map[string]any{"type": "string"}},
			"cookies":  map[string]any{"type": "object", "description": "cookie name -> value; merged into an existing identity unless replace=true", "additionalProperties": map[string]any{"type": "string"}},
			"note":     str("optional context: which account/role, how it was obtained"),
			"replace":  map[string]any{"type": "boolean", "description": "save: replace the whole material instead of merging (default false)"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action  string            `json:"action"`
				Name    string            `json:"name"`
				BaseURL string            `json:"base_url"`
				Headers map[string]string `json:"headers"`
				Cookies map[string]string `json:"cookies"`
				Note    string            `json:"note"`
				Replace bool              `json:"replace"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			action := strings.ToLower(strings.TrimSpace(a.Action))
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			store := t.ts.HTTPIdentities(taskID)
			switch action {
			case "save":
				it, err := store.Upsert(ctx, db.HTTPIdentityInput{
					Name: a.Name, BaseURL: a.BaseURL, Headers: a.Headers, Cookies: a.Cookies,
					Note: a.Note, Replace: a.Replace,
				})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{
					"identity": map[string]any{
						"name": it.Name, "base_url": it.BaseURL, "header_names": sortedKeys(it.Headers),
						"cookie_names": sortedKeys(it.Cookies), "note": it.Note, "updated_at": it.UpdatedAt,
					},
					"note": "Material stored sealed. Reference it as identity:\"" + it.Name + "\" in http_request / authz_diff / param_probe.",
				})
			case "list":
				list, err := store.ListMeta(ctx)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				// ListMeta never opens the sealed material, so a listing reports
				// material_set instead of header/cookie names. http_identity get <name>
				// is the single-entry door that returns the values.
				out := make([]map[string]any, 0, len(list))
				for _, it := range list {
					m := map[string]any{
						"name": it.Name, "base_url": it.BaseURL, "material_set": it.MaterialSet,
						"note": it.Note, "updated_at": it.UpdatedAt,
					}
					out = append(out, m)
				}
				return jsonResult(map[string]any{"count": len(out), "identities": out})
			case "get":
				it, err := store.Get(ctx, a.Name)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{
					"name": it.Name, "base_url": it.BaseURL, "headers": it.Headers, "cookies": it.Cookies,
					"note": it.Note, "updated_at": it.UpdatedAt,
				})
			case "delete":
				if err := store.Delete(ctx, a.Name); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"deleted": a.Name})
			default:
				return actool.Errorf("action must be save, list, get or delete"), nil
			}
		})
}

// httpLogin performs a login exchange and stores the resulting session as a
// named identity. It is deliberately narrow: one page fetch (for CSRF and
// pre-auth cookies), one credential POST, then capture the cookie jar. Anything
// more exotic (MFA, multi-step SSO) is a job for http_request plus http_identity
// save.
func (t *ToolSet) httpLogin() actool.CoreTool {
	return writeTool("http_login",
		"Log in to a Web application once and store the resulting session as a named HTTP identity, so later http_request / authz_diff / param_probe calls can use identity=<name> instead of copying cookies. "+
			"Flow: GET login_url (captures pre-auth cookies and a CSRF token from a hidden input), then POST username/password, following redirects, and save the cookie jar. Supports form or JSON bodies. If csrf_field is empty, the first hidden input whose name looks like csrf/token/authenticity/_token is used. "+
			"Use success_contains or success_status when the app returns 200 on failed logins too. Credentials are never echoed back.",
		obj(map[string]any{
			"identity":         str("name to store the session under, e.g. user_a (required)"),
			"login_url":        str("absolute http(s) URL of the login page or login API endpoint"),
			"method":           str("HTTP method for the credential request, default POST"),
			"content_type":     map[string]any{"type": "string", "enum": []any{"form", "json"}, "description": "body encoding: form (default) or json"},
			"username_field":   str("form/JSON field name for the username, default username"),
			"password_field":   str("form/JSON field name for the password, default password"),
			"username":         str("the account username/email"),
			"password":         str("the account password"),
			"extra_fields":     map[string]any{"type": "object", "description": "additional form/JSON fields (tenant, remember, ...)", "additionalProperties": map[string]any{"type": "string"}},
			"headers":          map[string]any{"type": "object", "description": "extra request headers for the login exchange (X-Requested-With, tenant header, ...)", "additionalProperties": map[string]any{"type": "string"}},
			"token_field":      str("optional JSON field path in the response that carries an API token (e.g. data.access_token); when set, the token is stored as an Authorization header on the identity instead of relying on cookies"),
			"token_header":     str("header that receives the token, default Authorization"),
			"token_prefix":     str("prefix before the token value, default \"Bearer \""),
			"csrf_field":       str("optional CSRF field name; empty = auto-detect a hidden input named like csrf/token/authenticity/_token"),
			"csrf_source":      map[string]any{"type": "string", "enum": []any{"html", "cookie", "none"}, "description": "where the CSRF value comes from: html hidden input (default), a cookie, or none"},
			"success_contains": str("optional substring that must appear in the response body to treat the login as successful"),
			"success_status":   intp("optional HTTP status that marks success; default any 2xx/3xx"),
			"base_url":         str("optional origin to record on the identity, e.g. https://app.example.com"),
			"note":             str("optional context for the identity"),
			"timeout_ms":       intp("per-request timeout in milliseconds; default 15000, max 60000"),
		}, "identity", "login_url", "username", "password"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Identity        string            `json:"identity"`
				LoginURL        string            `json:"login_url"`
				Method          string            `json:"method"`
				ContentType     string            `json:"content_type"`
				UsernameField   string            `json:"username_field"`
				PasswordField   string            `json:"password_field"`
				Username        string            `json:"username"`
				Password        string            `json:"password"`
				ExtraFields     map[string]string `json:"extra_fields"`
				Headers         map[string]string `json:"headers"`
				TokenField      string            `json:"token_field"`
				TokenHeader     string            `json:"token_header"`
				TokenPrefix     string            `json:"token_prefix"`
				CSRFField       string            `json:"csrf_field"`
				CSRFSource      string            `json:"csrf_source"`
				SuccessContains string            `json:"success_contains"`
				SuccessStatus   int               `json:"success_status"`
				BaseURL         string            `json:"base_url"`
				Note            string            `json:"note"`
				TimeoutMS       int               `json:"timeout_ms"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			name, err := normalizeLoginIdentity(a.Identity)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.LoginURL) == "" {
				return actool.Errorf("login_url is required"), nil
			}
			u, err := url.Parse(a.LoginURL)
			if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				return actool.Errorf("login_url must be an absolute http:// or https:// URL"), nil
			}
			method := strings.ToUpper(strings.TrimSpace(a.Method))
			if method == "" {
				method = http.MethodPost
			}
			if method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch {
				return actool.Errorf("method must be POST, PUT or PATCH for a credential request"), nil
			}
			ct := strings.ToLower(strings.TrimSpace(a.ContentType))
			if ct == "" {
				ct = "form"
			}
			if ct != "form" && ct != "json" {
				return actool.Errorf("content_type must be form or json"), nil
			}
			if strings.TrimSpace(a.UsernameField) == "" {
				a.UsernameField = "username"
			}
			if strings.TrimSpace(a.PasswordField) == "" {
				a.PasswordField = "password"
			}
			csrfSource := strings.ToLower(strings.TrimSpace(a.CSRFSource))
			if csrfSource == "" {
				csrfSource = "html"
			}
			if csrfSource != "html" && csrfSource != "cookie" && csrfSource != "none" {
				return actool.Errorf("csrf_source must be html, cookie or none"), nil
			}
			timeout := time.Duration(a.TimeoutMS) * time.Millisecond
			if timeout <= 0 {
				timeout = webToolDefaultTimeout
			}
			if timeout > webToolMaxTimeout {
				timeout = webToolMaxTimeout
			}

			client, err := t.webToolClient(ctx, "http_login")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			jar, _ := cookiejar.New(nil)
			client.Jar = jar
			runCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			// Step 1: fetch the login page for pre-auth cookies and the CSRF token.
			pageBody := ""
			if csrfSource == "html" || csrfSource == "cookie" {
				pageReq, rerr := http.NewRequestWithContext(runCtx, http.MethodGet, u.String(), nil)
				if rerr != nil {
					return actool.Errorf("build login page request: " + rerr.Error()), nil
				}
				pageReq.Header.Set("User-Agent", "artex-webtool/1.0")
				for k, v := range a.Headers {
					pageReq.Header.Set(k, v)
				}
				pageResp, rerr := egress.Do(egress.Current(), runCtx, u, func() (*http.Response, error) {
					return client.Do(pageReq)
				})
				if rerr != nil {
					return actool.Errorf("fetch login page: " + rerr.Error()), nil
				}
				raw, _ := io.ReadAll(io.LimitReader(pageResp.Body, webToolDefaultMaxBody))
				pageResp.Body.Close()
				pageBody = string(raw)
			}

			csrfName, csrfValue := "", ""
			switch csrfSource {
			case "html":
				csrfName = strings.TrimSpace(a.CSRFField)
				csrfName, csrfValue = detectCSRFToken(pageBody, csrfName)
			case "cookie":
				csrfName = strings.TrimSpace(a.CSRFField)
				if csrfName == "" {
					csrfName = "csrftoken"
				}
				for _, c := range jar.Cookies(u) {
					if strings.EqualFold(c.Name, csrfName) {
						csrfValue = c.Value
						break
					}
				}
			}
			if strings.TrimSpace(a.CSRFField) != "" && csrfValue == "" && csrfSource == "html" {
				return actool.Errorf(fmt.Sprintf("csrf_field %q was not found in the login page; pass csrf_source=none if the endpoint does not need one", a.CSRFField)), nil
			}

			// Step 2: credential request.
			var body io.Reader
			contentType := "application/x-www-form-urlencoded"
			if ct == "json" {
				payload := map[string]string{}
				for k, v := range a.ExtraFields {
					payload[k] = v
				}
				payload[a.UsernameField] = a.Username
				payload[a.PasswordField] = a.Password
				if csrfName != "" && csrfValue != "" {
					payload[csrfName] = csrfValue
				}
				raw, _ := json.Marshal(payload)
				body = strings.NewReader(string(raw))
				contentType = "application/json"
			} else {
				form := url.Values{}
				for k, v := range a.ExtraFields {
					form.Set(k, v)
				}
				form.Set(a.UsernameField, a.Username)
				form.Set(a.PasswordField, a.Password)
				if csrfName != "" && csrfValue != "" {
					form.Set(csrfName, csrfValue)
				}
				body = strings.NewReader(form.Encode())
			}
			loginReq, err := http.NewRequestWithContext(runCtx, method, u.String(), body)
			if err != nil {
				return actool.Errorf("build login request: " + err.Error()), nil
			}
			loginReq.Header.Set("Content-Type", contentType)
			loginReq.Header.Set("User-Agent", "artex-webtool/1.0")
			loginReq.Header.Set("Referer", u.String())
			for k, v := range a.Headers {
				loginReq.Header.Set(k, v)
			}
			start := time.Now()
			loginResp, err := egress.Do(egress.Current(), runCtx, u, func() (*http.Response, error) {
				return client.Do(loginReq)
			})
			if err != nil {
				return actool.Errorf("login request failed: " + err.Error()), nil
			}
			rawResp, _ := io.ReadAll(io.LimitReader(loginResp.Body, webToolDefaultMaxBody))
			loginResp.Body.Close()
			elapsed := time.Since(start)

			success := loginResp.StatusCode >= 200 && loginResp.StatusCode < 400
			if a.SuccessStatus > 0 {
				success = loginResp.StatusCode == a.SuccessStatus
			}
			if a.SuccessContains != "" && !strings.Contains(string(rawResp), a.SuccessContains) {
				success = false
			}

			cookies := map[string]string{}
			for _, c := range jar.Cookies(u) {
				cookies[c.Name] = c.Value
			}
			if loginResp.Request != nil && loginResp.Request.URL != nil {
				for _, c := range jar.Cookies(loginResp.Request.URL) {
					cookies[c.Name] = c.Value
				}
			}
			base := strings.TrimSpace(a.BaseURL)
			if base == "" {
				base = u.Scheme + "://" + u.Host
			}
			note := strings.TrimSpace(a.Note)
			if note == "" {
				note = "logged in via " + method + " " + u.Path
			}
			if !success {
				return jsonResult(map[string]any{
					"success": false, "status": loginResp.StatusCode, "final_url": responseURL(loginResp),
					"duration_ms":  elapsed.Milliseconds(),
					"body_preview": webToolPreview(string(rawResp), 400),
					"note":         "Login was not accepted; identity was NOT saved. Check the field names, the CSRF source, or the success condition.",
				})
			}
			savedHeaders := map[string]string{}
			if strings.TrimSpace(a.TokenField) != "" {
				tok, ok := jsonTokenAt(rawResp, a.TokenField)
				if !ok || tok == "" {
					return actool.Errorf(fmt.Sprintf("token_field %q was not found in the login response", a.TokenField)), nil
				}
				head := strings.TrimSpace(a.TokenHeader)
				if head == "" {
					head = "Authorization"
				}
				prefix := a.TokenPrefix
				if prefix == "" {
					prefix = "Bearer "
				}
				savedHeaders[head] = prefix + tok
			}
			taskID, terr := t.campaignTaskID()
			if terr != nil {
				return actool.Errorf(terr.Error()), nil
			}
			it, serr := t.ts.HTTPIdentities(taskID).Upsert(ctx, db.HTTPIdentityInput{
				Name: name, BaseURL: base, Headers: savedHeaders, Cookies: cookies, Note: note,
			})
			if serr != nil {
				return actool.Errorf("login succeeded but saving identity failed: " + serr.Error()), nil
			}
			return jsonResult(map[string]any{
				"success": true, "identity": it.Name, "status": loginResp.StatusCode,
				"final_url": responseURL(loginResp), "cookie_names": sortedKeys(cookies),
				"cookie_count": len(cookies), "csrf_field": csrfName, "duration_ms": elapsed.Milliseconds(),
				"note": "Session saved. Use identity:\"" + it.Name + "\" in http_request / authz_diff / param_probe.",
			})
		})
}

var loginIdentityNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func normalizeLoginIdentity(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("identity is required")
	}
	if !loginIdentityNameRE.MatchString(name) {
		return "", errors.New("identity must start with a letter/digit and contain only letters, digits, _, . or - (max 64)")
	}
	return name, nil
}

var httpIdentityInputRE = regexp.MustCompile(`(?is)<input\b[^>]*>`)

// httpIdentityAttr reads one attribute value from an <input> tag. Go's regexp
// engine has no backreferences, so the double- and single-quoted forms are two
// alternatives rather than a repeated quote group.
func httpIdentityAttr(tag, attr string) string {
	re := regexp.MustCompile(`(?is)\b` + regexp.QuoteMeta(attr) + `\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	if m[1] != "" {
		return m[1]
	}
	return m[2]
}

// detectCSRFToken returns the name/value of a hidden CSRF input. When want is
// empty it picks the first hidden input whose name looks like a CSRF token.
func detectCSRFToken(page, want string) (string, string) {
	for _, tag := range httpIdentityInputRE.FindAllString(page, -1) {
		name := strings.TrimSpace(httpIdentityAttr(tag, "name"))
		if name == "" {
			continue
		}
		if want != "" && !strings.EqualFold(name, want) {
			continue
		}
		if want == "" {
			typ := strings.ToLower(strings.TrimSpace(httpIdentityAttr(tag, "type")))
			lower := strings.ToLower(name)
			looksCSRF := strings.Contains(lower, "csrf") || strings.Contains(lower, "token") || strings.Contains(lower, "authenticity")
			if typ != "hidden" && !looksCSRF {
				continue
			}
			if !looksCSRF {
				continue
			}
		}
		return name, httpIdentityAttr(tag, "value")
	}
	return "", ""
}

// jsonTokenAt reads a dotted field path ("data.access_token") from a JSON body.
func jsonTokenAt(body []byte, path string) (string, bool) {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		return "", false
	}
	var cur any = root
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		cur, ok = m[part]
		if !ok {
			return "", false
		}
	}
	switch v := cur.(type) {
	case string:
		return v, true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	default:
		return "", false
	}
}

func responseURL(resp *http.Response) string {
	if resp != nil && resp.Request != nil && resp.Request.URL != nil {
		return resp.Request.URL.String()
	}
	return ""
}

func sortedKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
