package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGraphQLAuditFindsIntrospectionAndGraphiQL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Query().Get("query") == "" {
			fmt.Fprint(w, "<html><title>GraphiQL</title></html>")
			return
		}
		body := make([]byte, 4096)
		n, _ := r.Body.Read(body)
		if strings.Contains(string(body[:n]), "__schema") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`)
			return
		}
		fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").graphQLAudit(), map[string]any{
		"url":    srv.URL + "/graphql",
		"checks": []string{"introspection", "graphiql"},
	})
	findings, ok := out["findings"].([]any)
	if !ok || len(findings) != 2 {
		t.Fatalf("findings = %#v", out["findings"])
	}
	titles := []string{}
	for _, f := range findings {
		titles = append(titles, f.(map[string]any)["title"].(string))
	}
	found := strings.Join(titles, "|")
	if !strings.Contains(found, "introspection") || !strings.Contains(found, "IDE") {
		t.Fatalf("titles = %v", titles)
	}
}
