package agent

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWAFingerprintDetectsCloudflare(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("CF-Ray", "8a1b2c3d4e5f-SIN")
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("<html><title>Attention Required! | Cloudflare</title></html>"))
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").wafFingerprint(), map[string]any{"url": srv.URL + "/"})
	if got := out["best_match"].(string); got != "Cloudflare" {
		t.Fatalf("best_match = %q, want Cloudflare", got)
	}
	if !out["blocked"].(bool) {
		t.Fatal("blocked = false, want true")
	}
	if detected := out["detected"].([]any); len(detected) == 0 {
		t.Fatal("expected at least one signal")
	}
}

func TestWAFingerprintDetectsImpervaCookie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "incap_ses_123_456", Value: "abc"})
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("Request unsuccessful. Incapsula incident ID: 123-456"))
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").wafFingerprint(), map[string]any{"url": srv.URL + "/"})
	if got := out["best_match"].(string); got != "Imperva" {
		t.Fatalf("best_match = %q, want Imperva", got)
	}
}

func TestWAFingerprintPlainServerHasNoMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("hello"))
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").wafFingerprint(), map[string]any{"url": srv.URL + "/"})
	if got := out["best_match"].(string); got != "" {
		t.Fatalf("best_match = %q, want empty", got)
	}
	if detected := out["detected"].([]any); len(detected) != 0 {
		t.Fatalf("detected = %#v, want none", detected)
	}
}

func TestWAFingerprintRegisteredOnWorker(t *testing.T) {
	names := map[string]bool{}
	for _, tool := range NewToolSet(nil, "").WorkerTools() {
		names[tool.Name()] = true
	}
	if !names["waf_fingerprint"] {
		t.Fatal("WorkerTools missing waf_fingerprint")
	}
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == "waf_fingerprint" {
			return
		}
	}
	t.Fatal("BuiltinToolSeeds missing waf_fingerprint")
}
