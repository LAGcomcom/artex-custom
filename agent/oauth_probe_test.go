package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOAuthProbeFindsExternalRedirectAndMissingState(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirect := r.URL.Query().Get("redirect_uri")
		if redirect == "" {
			http.Error(w, "missing redirect", http.StatusBadRequest)
			return
		}
		// Accept every redirect to make the external-host variant visible.
		if strings.Contains(redirect, "evil.example") {
			w.Header().Set("Location", redirect+"?code=abc")
			w.WriteHeader(http.StatusFound)
			return
		}
		if r.URL.Query().Get("state") == "" {
			w.Header().Set("Location", redirect+"?code=abc")
			w.WriteHeader(http.StatusFound)
			return
		}
		if r.URL.Query().Get("code_challenge") == "" {
			w.Header().Set("Location", redirect+"?code=abc")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Location", redirect+"?code=abc&state="+r.URL.Query().Get("state"))
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	redirect := srv.URL + "/callback"
	out := callWebTool(t, NewToolSet(nil, "").oauthProbe(), map[string]any{
		"authorize_url": srv.URL + "/authorize",
		"redirect_uri":  redirect,
		"state":         "expected",
		"expect_pkce":   true,
	})
	findings, ok := out["findings"].([]any)
	if !ok || len(findings) == 0 {
		t.Fatalf("findings = %#v", out["findings"])
	}
	titles := []string{}
	for _, f := range findings {
		titles = append(titles, fmt.Sprint(f.(map[string]any)["title"]))
	}
	joined := strings.Join(titles, "|")
	if !strings.Contains(joined, "redirect_uri") {
		t.Fatalf("titles = %v", titles)
	}
	if !strings.Contains(joined, "state") {
		t.Fatalf("titles = %v", titles)
	}
}
