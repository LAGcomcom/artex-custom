package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// The campaign layer must not echo secrets: writes return metadata only, the
// listing defaults to metadata, and the single-entry getters are the only doors
// to a sealed value.

func TestLootViewRedactedCarriesValueSetNotValue(t *testing.T) {
	v := lootView(&db.TaskLoot{ID: 7, Kind: "ntlm", ValueSet: true}, true)
	if _, has := v["value"]; has {
		t.Fatalf("redacted view leaked value: %v", v)
	}
	if v["value_set"] != true {
		t.Fatalf("value_set = %v, want true", v["value_set"])
	}
	full := lootView(&db.TaskLoot{ID: 8, Kind: "ntlm", Value: "s3cret"}, true)
	if _, has := full["value"]; has {
		t.Fatalf("redacted view leaked decrypted value: %v", full)
	}
	if full["value_set"] != true {
		t.Fatalf("value_set = %v, want true", full["value_set"])
	}
}

func TestPivotViewRedactedCarriesProxySetNotProxy(t *testing.T) {
	v := pivotView(&db.TaskPivot{ID: 3, FromHost: "10.0.0.5", ToCIDR: "10.0.1.0/24", Method: "socks", ProxySet: true}, true)
	if _, has := v["proxy"]; has {
		t.Fatalf("redacted view leaked proxy: %v", v)
	}
	if v["proxy_set"] != true {
		t.Fatalf("proxy_set = %v, want true", v["proxy_set"])
	}
	full := pivotView(&db.TaskPivot{ID: 4, Proxy: "socks5://u:p@h:1080"}, false)
	if full["proxy"] != "socks5://u:p@h:1080" {
		t.Fatalf("unredacted view = %v", full)
	}
}

func TestSessionViewHasShellIsNotStatus(t *testing.T) {
	openNoShell := sessionView(&db.TaskSession{ID: 1, Proto: "smb", Host: "h", Status: "open"})
	if openNoShell["has_shell"] != false {
		t.Fatalf("open without shell_session_id: has_shell = %v", openNoShell["has_shell"])
	}
	withShell := sessionView(&db.TaskSession{ID: 2, Proto: "smb", Host: "h", Status: "open", ShellSessionID: "s1"})
	if withShell["has_shell"] != true {
		t.Fatalf("with shell_session_id: has_shell = %v", withShell["has_shell"])
	}
}

func TestCampaignToolsDescriptionsMatchBehaviour(t *testing.T) {
	ts := NewToolSet(nil, "")
	cases := []struct {
		name string
		got  string
		want string
	}{
		{"loot_add", ts.lootAdd().Description(), "loot_get"},
		{"pivot_add", ts.pivotAdd().Description(), "pivot_get"},
		{"loot_list", ts.lootList().Description(), "loot_get"},
		{"pivot_list", ts.pivotList().Description(), "pivot_get"},
		{"session_list", ts.sessionList().Description(), "has_shell"},
	}
	for _, c := range cases {
		if !strings.Contains(c.got, c.want) {
			t.Errorf("%s description does not mention %q: %s", c.name, c.want, c.got)
		}
	}
	if strings.Contains(ts.lootList().Description(), "Values are returned decrypted so you can use them") {
		t.Error("loot_list description still claims values are returned by default")
	}
	worker := toolNameSet(ts.WorkerTools())
	for _, name := range []string{"loot_get", "pivot_get"} {
		if !worker[name] {
			t.Errorf("WorkerTools missing %s", name)
		}
	}
}

func TestLootAddDoesNotEchoValue(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ensureTestSecrets(t, d)
	task := createCampaignAgentTask(t, d)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	raw := callCampaignToolRaw(t, ts.lootAdd(), `{"kind":"password","host":"10.9.0.1","username":"svc","value":"TopSecret123!"}`)
	if strings.Contains(raw, "TopSecret123!") {
		t.Fatalf("loot_add echoed the value: %s", raw)
	}
	if !strings.Contains(raw, `"value_set":true`) {
		t.Fatalf("loot_add lost value_set: %s", raw)
	}
}

func TestPivotAddDoesNotEchoProxy(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ensureTestSecrets(t, d)
	task := createCampaignAgentTask(t, d)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	raw := callCampaignToolRaw(t, ts.pivotAdd(), `{"from_host":"10.9.0.1","to_cidr":"10.9.1.0/24","method":"socks","proxy":"socks5://user:TopSecret@10.9.0.1:1080"}`)
	if strings.Contains(raw, "TopSecret") {
		t.Fatalf("pivot_add echoed the proxy: %s", raw)
	}
	if !strings.Contains(raw, `"proxy_set":true`) {
		t.Fatalf("pivot_add lost proxy_set: %s", raw)
	}
}

func TestLootListDefaultsMetadata(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ensureTestSecrets(t, d)
	task := createCampaignAgentTask(t, d)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	callCampaignToolRaw(t, ts.lootAdd(), `{"kind":"password","host":"10.9.0.2","username":"svc","value":"HiddenValue42"}`)
	listRaw := callCampaignToolRaw(t, ts.lootList(), `{"kind":"password"}`)
	if strings.Contains(listRaw, "HiddenValue42") {
		t.Fatalf("loot_list returned the value by default: %s", listRaw)
	}
	if !strings.Contains(listRaw, `"value_set":true`) {
		t.Fatalf("loot_list lost value_set: %s", listRaw)
	}
	// The explicit opt-in still decrypts, for the rare caller that wants a page.
	withValues := callCampaignToolRaw(t, ts.lootList(), `{"kind":"password","with_values":true}`)
	if !strings.Contains(withValues, "HiddenValue42") {
		t.Fatalf("loot_list with_values=true did not decrypt: %s", withValues)
	}
}

func TestLootGetReturnsValue(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ensureTestSecrets(t, d)
	task := createCampaignAgentTask(t, d)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	addRaw := callCampaignToolRaw(t, ts.lootAdd(), `{"kind":"password","host":"10.9.0.2","username":"svc","value":"HiddenValue42"}`)
	var added struct {
		Loot struct {
			ID int64 `json:"id"`
		} `json:"loot"`
	}
	if err := json.Unmarshal([]byte(addRaw), &added); err != nil || added.Loot.ID == 0 {
		t.Fatalf("loot_add result: %s (%v)", addRaw, err)
	}
	gotRaw := callCampaignToolRaw(t, ts.lootGet(), `{"loot_id":`+strconv.FormatInt(added.Loot.ID, 10)+`}`)
	if !strings.Contains(gotRaw, "HiddenValue42") {
		t.Fatalf("loot_get did not return the value: %s", gotRaw)
	}
	// A missing id is an error, not an empty secret.
	missing := callCampaignToolRaw(t, ts.lootGet(), `{"loot_id":999999}`)
	if !strings.Contains(missing, "not found") {
		t.Fatalf("loot_get missing id = %s", missing)
	}
}

func callCampaignToolRaw(t *testing.T, tool actool.CoreTool, input string) string {
	t.Helper()
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("%s: transport error: %v", tool.Name(), err)
	}
	return res.Flatten()
}

func createCampaignAgentTask(t *testing.T, d *db.DB) *db.Task {
	t.Helper()
	task, err := d.CreateTask("campaign agent test", "x", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.Exec(`DELETE FROM tasks WHERE id = $1`, task.ID)
	})
	return task
}
