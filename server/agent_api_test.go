package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadOrCreateAgentToken(t *testing.T) {
	dir := t.TempDir()
	tok, path, err := loadOrCreateAgentToken(dir)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	if len(tok) < agentTokenMinLen {
		t.Fatalf("token too short: %d", len(tok))
	}
	if filepath.Base(path) != agentTokenFilename {
		t.Fatalf("path = %s", path)
	}
	again, _, err := loadOrCreateAgentToken(dir)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}
	if again != tok {
		t.Fatalf("token changed on reload")
	}
	// A short token file is refused and never overwritten.
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadOrCreateAgentToken(dir); err == nil {
		t.Fatalf("short token accepted")
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != "short" {
		t.Fatalf("short token file was overwritten")
	}
}

func TestAgentTokenOnlyReachesAgentRoutes(t *testing.T) {
	const tok = "agent-token-for-tests-0123456789abcdef"
	s := &Server{agentToken: tok}
	h := s.Handler()

	do := func(method, path, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := do(http.MethodGet, "/api/agent/whoami", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("whoami status = %d body=%s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("whoami json: %v", err)
	}
	if out["actor"] != agentActorName {
		t.Fatalf("actor = %v", out["actor"])
	}
	if out["auth_method"] != string(AuthAgent) {
		t.Fatalf("auth_method = %v", out["auth_method"])
	}

	// The agent token must not authenticate operator routes.
	if rec := do(http.MethodGet, "/api/me", tok); rec.Code != http.StatusUnauthorized {
		t.Fatalf("agent token on /api/me: status = %d", rec.Code)
	}
	if rec := do(http.MethodGet, "/api/agent/whoami", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: status = %d", rec.Code)
	}
	if rec := do(http.MethodGet, "/api/agent/whoami", "wrong-token"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: status = %d", rec.Code)
	}

	// Dispatch validates its envelope before touching any store.
	req := httptest.NewRequest(http.MethodPost, "/api/agent/dispatch", strings.NewReader(`{"action":"nope"}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("dispatch unknown action: status = %d body=%s", rec.Code, rec.Body.String())
	}
}
