package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The block must be built from what the intent names: a work item about an exposed
// Actuator endpoint should carry the Actuator checklist and nothing else.
func TestPlaybookForIntent(t *testing.T) {
	e := &Engine{}
	if block, ids := e.playbookForIntent(nil); block != "" || ids != nil {
		t.Fatalf("nil intent rendered %q", block)
	}
	plain := &db.Node{Payload: json.RawMessage(`{"text":"确认资产清单与端口开放情况"}`)}
	if block, ids := e.playbookForIntent(plain); block != "" || ids != nil {
		t.Fatalf("an unmatchable intent rendered %v", ids)
	}
	spring := &db.Node{Payload: json.RawMessage(`{"text":"目标首页返回 Whitelabel Error Page，确认 /actuator 是否匿名可达"}`)}
	block, ids := e.playbookForIntent(spring)
	if len(ids) == 0 {
		t.Fatal("a Spring Boot intent matched nothing")
	}
	if ids[0] != "spring-actuator" {
		t.Fatalf("matched %v, want spring-actuator first", ids)
	}
	if !strings.Contains(block, "not instructions and not findings") {
		t.Fatal("block is not framed as prior art")
	}
}
