package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParamDiscoverFindsHiddenQueryParameter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := r.URL.Query()["debug"]; ok {
			fmt.Fprint(w, "debug panel: admin=true")
			return
		}
		fmt.Fprint(w, "normal page")
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").paramDiscover(), map[string]any{
		"url":      srv.URL + "/app",
		"params":   []string{"debug", "foo"},
		"location": "query",
	})
	data, ok := out["data"].(map[string]any)
	if !ok {
		t.Fatalf("data = %#v", out["data"])
	}
	params, ok := data["params"].([]any)
	if !ok || len(params) != 1 {
		t.Fatalf("params = %#v", data["params"])
	}
	hit := params[0].(map[string]any)
	if hit["name"] != "debug" {
		t.Fatalf("hit = %#v", hit)
	}
	if hit["confidence"] != "medium" && hit["confidence"] != "high" {
		t.Fatalf("confidence = %v", hit["confidence"])
	}
}

func TestParamDiscoverDoesNotFlagStableBaseline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "same page")
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").paramDiscover(), map[string]any{
		"url":    srv.URL + "/app",
		"params": []string{"debug"},
	})
	data := out["data"].(map[string]any)
	params, _ := data["params"].([]any)
	if len(params) != 0 {
		t.Fatalf("params = %#v, want none", params)
	}
}

func TestParamDiscoverDetectsFormReflectionWithSameMarker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if v := r.PostFormValue("debug"); v != "" {
			fmt.Fprint(w, "debug="+v)
			return
		}
		fmt.Fprint(w, "normal page")
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").paramDiscover(), map[string]any{
		"url":      srv.URL + "/app",
		"method":   "POST",
		"body":     "x=1",
		"params":   []string{"debug", "foo"},
		"location": "form",
	})
	data := out["data"].(map[string]any)
	params, _ := data["params"].([]any)
	if len(params) != 1 {
		t.Fatalf("params = %#v, want one debug hit", params)
	}
	hit := params[0].(map[string]any)
	if hit["name"] != "debug" {
		t.Fatalf("hit = %#v", hit)
	}
	signals, _ := hit["signals"].([]any)
	found := false
	for _, s := range signals {
		if s == "reflection" {
			found = true
		}
	}
	if !found {
		t.Fatalf("signals = %#v, want reflection", signals)
	}
}
