package main

import (
	"encoding/json"
	"os"
	"testing"
)

func TestAgentSelfConfigRequests(t *testing.T) {
	t.Setenv("AppData", t.TempDir())
	a := &agentSession{
		cfg:     config{Home: t.TempDir(), PanelPort: 8787},
		wake:    make(chan struct{}, 1),
		seen:    map[string]bool{}, seenCombo: map[string]bool{},
		keeper:  newKeeper(),
		conf:    defaultAgentConfig(),
		pending: map[string]string{},
		levels:  agentThinkingLevels,
	}

	res := a.handleRequest(agentRequest{ID: "r1", Action: "get_config"})
	if !res.OK || res.Config == nil || res.Config.Model != defaultAgentConfig().Model {
		t.Fatalf("get_config: %+v", res)
	}

	res = a.handleRequest(agentRequest{ID: "r2", Action: "set_model", Model: "auto/gpt-6.2-sol"})
	if !res.OK || res.Applied != "magpie/auto/gpt-6.2-sol" {
		t.Fatalf("set_model: %+v", res)
	}
	if got := loadAgentConfig(); got.Model != "auto/gpt-6.2-sol" || got.AutoModel {
		t.Fatalf("persisted model: %+v", got)
	}

	res = a.handleRequest(agentRequest{ID: "r3", Action: "set_model", Model: agentAutoModel})
	if !res.OK || !loadAgentConfig().AutoModel {
		t.Fatalf("auto model: %+v", res)
	}

	res = a.handleRequest(agentRequest{ID: "r4", Action: "set_thinking", Level: "xhigh"})
	if !res.OK || res.Applied != "xhigh" || loadAgentConfig().Thinking != "xhigh" {
		t.Fatalf("set_thinking: %+v", res)
	}

	res = a.handleRequest(agentRequest{ID: "r5", Action: "set_thinking", Level: "nope"})
	if res.OK || res.Error == "" {
		t.Fatalf("bad level should fail: %+v", res)
	}

	on := false
	res = a.handleRequest(agentRequest{ID: "r6", Action: "set_auto_retry", Enabled: &on})
	if !res.OK || loadAgentConfig().AutoRetry {
		t.Fatalf("set_auto_retry: %+v", res)
	}

	// 请求文件往返
	reqs := agentRequestFile{Requests: []agentRequest{{ID: "x1", Action: "get_config"}}}
	b, _ := json.Marshal(reqs)
	if err := os.WriteFile(requestsPath(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	got := readRequests()
	if len(got.Requests) != 1 || got.Requests[0].ID != "x1" {
		t.Fatalf("readRequests: %+v", got)
	}
	writeResponses([]agentResponse{{ID: "x1", OK: true}})
	if rs := readResponses(); len(rs.Responses) != 1 || !rs.Responses[0].OK {
		t.Fatalf("responses: %+v", rs)
	}
	clearRequests()
	if len(readRequests().Requests) != 0 {
		t.Fatalf("clearRequests failed")
	}
}
