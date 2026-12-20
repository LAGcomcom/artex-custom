package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// campaign_ingest turns a netexec log into loot plus sessions, and links each
// session to the loot it authenticated with when the match is unique.

func TestLootMatchKeyNormalizesDomainUser(t *testing.T) {
	if got := lootMatchKey("10.0.0.5.", `CORP\SVC_Backup`); got != "10.0.0.5|svc_backup" {
		t.Fatalf("key = %q", got)
	}
	if got := lootMatchKey("10.0.0.5", "svc_backup"); got != "10.0.0.5|svc_backup" {
		t.Fatalf("bare user key = %q", got)
	}
}

func TestSelectLootRefResolvesByKind(t *testing.T) {
	refs := []campaignLootRef{{id: 7, kind: "password"}, {id: 9, kind: "ntlm"}}
	if id, ok := selectLootRef(refs, "ntlm"); !ok || id != 9 {
		t.Fatalf("ntlm ref = %d,%v; want 9,true", id, ok)
	}
	if id, ok := selectLootRef(refs, "password"); !ok || id != 7 {
		t.Fatalf("password ref = %d,%v; want 7,true", id, ok)
	}
	if _, ok := selectLootRef(refs, ""); ok {
		t.Fatal("a bare ambiguous match linked without a kind")
	}
	same := []campaignLootRef{{id: 1, kind: "ntlm"}, {id: 2, kind: "ntlm"}}
	if _, ok := selectLootRef(same, "ntlm"); ok {
		t.Fatal("two same-kind candidates linked a guess")
	}
	if id, ok := selectLootRef([]campaignLootRef{{id: 5, kind: "password"}}, ""); !ok || id != 5 {
		t.Fatalf("unique ref = %d,%v; want 5,true", id, ok)
	}
	// The same credential reported twice is still one loot row.
	dup := []campaignLootRef{{id: 5, kind: "password"}, {id: 5, kind: "password"}}
	if id, ok := selectLootRef(dup, "password"); !ok || id != 5 {
		t.Fatalf("duplicate ref = %d,%v; want 5,true", id, ok)
	}
}

func TestCampaignIngestLinksPasswordAndNTLMToTheirKind(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ensureTestSecrets(t, d)
	task := createCampaignAgentTask(t, d)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	base := t.TempDir()
	dir := filepath.Join(base, "run-1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ts.workBase = base
	log := strings.Join([]string{
		"SMB                      10.0.0.5       445    DC01             [+] corp.local\\svc_backup:Passw0rd!",
		"SMB                      10.0.0.5       445    DC01             [+] corp.local\\svc_backup:0123456789ABCDEF0123456789ABCDEF",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "nxc.log"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	in, _ := json.Marshal(map[string]any{"format": "netexec", "path": "nxc.log"})
	if res, err := ts.campaignIngestTool().Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir}); err != nil {
		t.Fatalf("campaign_ingest: %v", err)
	} else {
		t.Logf("ingest result: %s", res.Flatten())
	}
	ctx := context.Background()
	loot, err := d.Loot(task.ID).List(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	ntlmID := int64(0)
	for _, l := range loot {
		if l.Kind == "ntlm" {
			ntlmID = l.ID
		}
	}
	if ntlmID == 0 {
		t.Fatalf("loot = %+v, want an ntlm row", loot)
	}
	sessions, err := d.Sessions(task.ID).List(ctx, "all")
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d, want 1", len(sessions))
	}
	if sessions[0].LootID == nil || *sessions[0].LootID != ntlmID {
		t.Fatalf("session loot_id = %v, want the ntlm row %d", sessions[0].LootID, ntlmID)
	}
}

func TestCampaignIngestLinksSessionToLoot(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ensureTestSecrets(t, d)
	task := createCampaignAgentTask(t, d)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	base := t.TempDir()
	dir := filepath.Join(base, "run-1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ts.workBase = base
	log := strings.Join([]string{
		"SMB                      10.0.0.5       445    DC01             [*] Windows Server 2019 (name:DC01) (domain:corp.local)",
		"SMB                      10.0.0.5       445    DC01             [+] corp.local\\svc_backup:Passw0rd! (Pwn3d!)",
		"SMB                      10.0.0.5       445    DC01             [+] corp.local\\other:OtherPass!",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "nxc.log"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	in, _ := json.Marshal(map[string]any{"format": "netexec", "path": "nxc.log"})
	res, err := ts.campaignIngestTool().Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir})
	if err != nil {
		t.Fatalf("campaign_ingest: %v", err)
	}
	t.Logf("ingest result: %s", res.Flatten())
	ctx := context.Background()
	sessions, err := d.Sessions(task.ID).List(ctx, "all")
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 2 {
		t.Fatalf("sessions = %d, want 2", len(sessions))
	}
	loot, err := d.Loot(task.ID).List(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	byUser := map[string]int64{}
	for _, l := range loot {
		byUser[l.Username] = l.ID
	}
	for _, s := range sessions {
		want, ok := byUser[strings.TrimPrefix(s.Identity, "corp.local\\")]
		if !ok {
			t.Fatalf("no loot for session %+v", s)
		}
		if s.LootID == nil || *s.LootID != want {
			t.Fatalf("session %s loot_id = %v, want %d", s.Identity, s.LootID, want)
		}
	}
}
