package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAnalyzeJSSurfaceExtractsEndpointsParamsAndSecrets(t *testing.T) {
	body := `
const baseURL = "https://api.example.com/v1";
fetch("/api/users?page=1&limit=20");
fetch("/api/orders", { method: "POST", body: "{}" });
axios.get("/api/profile");
axios.post("/api/login", { user: "a" });
$.get("/api/legacy/list");
const cfg = { apiKey: "b7f9c2d4e6a8b0c2d4e6" };
const aws = "AKIAZ7Q2M4X6P8R2T4V6";
const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
//# sourceMappingURL=app.js.map
`
	out := analyzeJSSurface(body, "https://app.example.com/static/app.js")

	want := map[string]string{
		"/api/users?page=1&limit=20": "GET",
		"/api/orders":                "POST",
		"/api/profile":               "GET",
		"/api/login":                 "POST",
		"/api/legacy/list":           "GET",
	}
	for _, ep := range out.Endpoints {
		if method, ok := want[ep.Path]; ok && ep.Method == method {
			delete(want, ep.Path)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing endpoints: %v (got %+v)", want, out.Endpoints)
	}
	for _, ep := range out.Endpoints {
		if ep.Path == "/api/users?page=1&limit=20" {
			if len(ep.Params) != 2 || ep.Params[0] != "limit" || ep.Params[1] != "page" {
				t.Fatalf("params = %v, want [limit page]", ep.Params)
			}
		}
	}
	kinds := map[string]bool{}
	for _, s := range out.Secrets {
		kinds[s.Kind] = true
		if strings.Contains(s.Preview, "AKIAZ7Q2M4X6P8R2T4V6") || strings.Contains(s.Preview, "b7f9c2d4e6a8b0c2d4e6") {
			t.Fatalf("secret preview leaks the full value: %q", s.Preview)
		}
		if len(s.SHA256) != 64 {
			t.Fatalf("secret %s sha256 = %q", s.Kind, s.SHA256)
		}
	}
	for _, wantKind := range []string{"aws_access_key", "jwt", "generic_secret"} {
		if !kinds[wantKind] {
			t.Fatalf("missing secret kind %s (got %+v)", wantKind, out.Secrets)
		}
	}
	if len(out.SourceMaps) != 1 || out.SourceMaps[0] != "app.js.map" {
		t.Fatalf("source maps = %v", out.SourceMaps)
	}
	foundBase := false
	for _, b := range out.BaseURLs {
		if b == "https://api.example.com/v1" {
			foundBase = true
		}
	}
	if !foundBase {
		t.Fatalf("base urls = %v", out.BaseURLs)
	}
}

func TestAnalyzeJSSurfaceIgnoresStaticAssets(t *testing.T) {
	body := `const a = "/static/app.js"; const b = "/images/logo.png"; const c = "/css/main.css"; fetch("/api/health");`
	out := analyzeJSSurface(body, "https://app.example.com/app.js")
	for _, ep := range out.Endpoints {
		switch ep.Path {
		case "/static/app.js", "/images/logo.png", "/css/main.css":
			t.Fatalf("static asset kept as endpoint: %+v", ep)
		}
	}
	found := false
	for _, ep := range out.Endpoints {
		if ep.Path == "/api/health" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing /api/health in %+v", out.Endpoints)
	}
}

func TestExtractHTMLScriptsSkipsNonJSInlineAndSeparatesCrossOrigin(t *testing.T) {
	body := `<html><head>
<script src="/static/app.js"></script>
<script src="https://cdn.other.example/lib.js"></script>
<script type="application/json">{"a":1}</script>
<script type="module">fetch("/api/inline")</script>
</head></html>`
	base, _ := url.Parse("https://app.example.com/login")
	external, inline := extractHTMLScripts(body, base)
	if len(external) != 2 || external[0] != "https://app.example.com/static/app.js" || external[1] != "https://cdn.other.example/lib.js" {
		t.Fatalf("external = %v", external)
	}
	if len(inline) != 1 || !strings.Contains(inline[0], "/api/inline") {
		t.Fatalf("inline = %v", inline)
	}
}

func TestJSSurfaceRegisteredOnWorker(t *testing.T) {
	names := map[string]bool{}
	for _, tool := range NewToolSet(nil, "").WorkerTools() {
		names[tool.Name()] = true
	}
	if !names["js_surface"] {
		t.Fatal("WorkerTools missing js_surface")
	}
	seeded := false
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == "js_surface" {
			seeded = true
			break
		}
	}
	if !seeded {
		t.Fatal("BuiltinToolSeeds missing js_surface")
	}
}

func TestJSSurfaceToolFetchesPageAndSameOriginScripts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<html><head><script src="/static/app.js"></script></head><body><script>fetch("/api/inline");</script></body></html>`)
		case "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/from-js"); const k = "AKIAZ7Q2M4X6P8R2T4V6";`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").jsSurface(), map[string]any{"url": srv.URL + "/app"})
	endpoints, _ := out["endpoints"].([]any)
	found := map[string]bool{}
	for _, raw := range endpoints {
		ep, _ := raw.(map[string]any)
		if p, _ := ep["path"].(string); p != "" {
			found[p] = true
		}
	}
	if !found["/api/from-js"] || !found["/api/inline"] {
		t.Fatalf("endpoints = %v, want the external and inline script routes", found)
	}
	secrets, _ := out["secrets"].([]any)
	if len(secrets) == 0 {
		t.Fatalf("secrets = %v, want the AWS-shaped literal", secrets)
	}
}
