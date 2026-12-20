package agent

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestRaceProbeBurstCollectsAttemptsAndVaryingFields(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, "{\"seq\":%d,\"ok\":true}", n)
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").raceProbe(), map[string]any{
		"url": srv.URL + "/redeem", "method": "POST", "body": "coupon=1", "count": 5,
	})
	if got := int(out["attempted"].(float64)); got != 5 {
		t.Fatalf("attempted = %d, want 5", got)
	}
	if got := int(out["completed"].(float64)); got != 5 {
		t.Fatalf("completed = %d, want 5", got)
	}
	if attempts := out["attempts"].([]any); len(attempts) != 5 {
		t.Fatalf("attempts = %d, want 5", len(attempts))
	}
	varying := out["varying_fields"].([]any)
	if len(varying) == 0 {
		t.Fatal("expected seq to vary between responses")
	}
	found := false
	for _, raw := range varying {
		if raw.(map[string]any)["path"] == "seq" {
			found = true
		}
	}
	if !found {
		t.Fatalf("varying fields = %#v, want seq", varying)
	}
	if got := out["verdict"].(string); got != "variable" {
		t.Fatalf("verdict = %q, want variable", got)
	}
}

func TestRaceProbeCountsSuccessBeyondLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"result":"success"}`)
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").raceProbe(), map[string]any{
		"url": srv.URL + "/redeem", "method": "POST", "count": 3,
		"success_contains": "success", "max_success": 1,
	})
	if got := int(out["success_count"].(float64)); got != 3 {
		t.Fatalf("success_count = %d, want 3", got)
	}
	if got := out["verdict"].(string); got != "race_lead" {
		t.Fatalf("verdict = %q, want race_lead", got)
	}
}

func TestRaceProbeJSONFieldsFlatten(t *testing.T) {
	fields := raceProbeJSONFields([]byte(`{"data":{"balance":10,"tags":["a","b"]},"ok":true}`))
	if fields["data.balance"] != "10" || fields["data.tags[0]"] != "a" || fields["ok"] != "true" {
		t.Fatalf("fields = %#v", fields)
	}
}

func TestRaceProbeRegisteredOnWorker(t *testing.T) {
	names := map[string]bool{}
	for _, tool := range NewToolSet(nil, "").WorkerTools() {
		names[tool.Name()] = true
	}
	if !names["race_probe"] {
		t.Fatal("WorkerTools missing race_probe")
	}
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == "race_probe" {
			return
		}
	}
	t.Fatal("BuiltinToolSeeds missing race_probe")
}

var _ = json.Marshal
