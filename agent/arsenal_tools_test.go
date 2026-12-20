package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/arsenal"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func arsenalResultText(r actool.Result) string {
	var b strings.Builder
	for _, blk := range r.Content {
		b.WriteString(blk.Text)
	}
	return b.String()
}

func TestArsenalToolsRegistered(t *testing.T) {
	ts := NewToolSet(nil, "")
	worker := toolNameSet(ts.WorkerTools())
	for _, name := range []string{"arsenal_search", "arsenal_record", "arsenal_list", "chain_plan", "chain_run"} {
		if !worker[name] {
			t.Fatalf("WorkerTools missing %s", name)
		}
	}
}

// arsenal_search is pure data: no task, no database, so a nil tool context still
// has to produce the block. If it ever starts needing a store, this is where
// that shows up.
func TestArsenalSearchReturnsABlock(t *testing.T) {
	ts := NewToolSet(nil, "")
	res, err := ts.arsenalSearch().Call(context.Background(), json.RawMessage(`{"query":"spring boot actuator whitelabel error page","limit":2,"target":"http://10.0.0.9:8080"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("tool returned an error: %s", arsenalResultText(res))
	}
	text := arsenalResultText(res)
	for _, want := range []string{"spring-actuator-read", "prior art", "http://10.0.0.9:8080"} {
		if !strings.Contains(text, want) {
			t.Errorf("block is missing %q:\n%s", want, text)
		}
	}
}

func TestArsenalSearchSaysWhenNothingMatches(t *testing.T) {
	ts := NewToolSet(nil, "")
	res, err := ts.arsenalSearch().Call(context.Background(), json.RawMessage(`{"query":"a plain brochure site"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(arsenalResultText(res), `"matched":false`) {
		t.Errorf("empty match does not say so: %s", arsenalResultText(res))
	}
}

func TestChainPlanFillsAndReportsMissing(t *testing.T) {
	ts := NewToolSet(nil, "")
	res, err := ts.chainPlan().Call(context.Background(), json.RawMessage(`{"chain_id":"upload-to-shell","target":"http://10.0.0.9"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("chain_plan error: %s", arsenalResultText(res))
	}
	text := arsenalResultText(res)
	if strings.Contains(text, "{{TARGET}}") {
		t.Error("plan left {{TARGET}} unfilled")
	}
	if !strings.Contains(text, "10.0.0.9") {
		t.Error("plan does not carry the target")
	}
	if !strings.Contains(text, `"missing"`) {
		t.Error("plan does not report the placeholders it could not fill")
	}
	if !strings.Contains(text, "webshell_add") {
		t.Error("plan does not say to record the foothold")
	}
}

func TestRankPayloadsByHistoryMovesTheWorkedEntryUp(t *testing.T) {
	items := []arsenal.Payload{
		{ID: "spring-actuator-read", Name: "Spring"},
		{ID: "spring-gateway-spel", Name: "Gateway"},
		{ID: "nacos-default", Name: "Nacos"},
	}
	stats := map[string]db.ArsenalStat{
		"nacos-default":       {ArsenalID: "nacos-default", Worked: 2},
		"spring-gateway-spel": {ArsenalID: "spring-gateway-spel", Failed: 2},
	}
	got := rankPayloadsByHistory(items, stats)
	if got[0].ID != "nacos-default" {
		t.Fatalf("order = %v, want nacos-default first", idsOfPayloads(got))
	}
	if got[len(got)-1].ID != "spring-gateway-spel" {
		t.Fatalf("order = %v, want the failed entry last", idsOfPayloads(got))
	}
}

func TestRankPayloadsDoesNothingWithoutHistory(t *testing.T) {
	items := []arsenal.Payload{{ID: "a"}, {ID: "b"}}
	got := rankPayloadsByHistory(items, nil)
	if len(got) != 2 || got[0].ID != "a" {
		t.Fatalf("order changed without history: %v", idsOfPayloads(got))
	}
}

func idsOfPayloads(items []arsenal.Payload) []string {
	out := make([]string, len(items))
	for i := range items {
		out[i] = items[i].ID
	}
	return out
}

func TestChainPlanUnknownIDListsTheRealOnes(t *testing.T) {
	ts := NewToolSet(nil, "")
	res, _ := ts.chainPlan().Call(context.Background(), json.RawMessage(`{"chain_id":"nope","target":"x"}`), nil)
	if !res.IsError {
		t.Fatal("an unknown chain id was accepted")
	}
	if !strings.Contains(arsenalResultText(res), "upload-to-shell") {
		t.Errorf("the error does not list the available chains: %s", arsenalResultText(res))
	}
}
