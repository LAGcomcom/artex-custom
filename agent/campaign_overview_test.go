package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// campaignOverview is what the planner reads every round: it must be
// metadata-only (no loot value, no pivot proxy) and must report truncation and
// read failures instead of silently dropping blocks.

func TestCampaignOverviewMetadataOnly(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ensureTestSecrets(t, d)
	task := createCampaignAgentTask(t, d)
	ctx := context.Background()
	// More than the overview cap, so truncation counts have to be real.
	for i := 0; i < campaignOverviewCap+3; i++ {
		if _, err := d.Loot(task.ID).Upsert(ctx, db.TaskLootInput{
			Kind: "password", Host: "10.9.0.1", Username: "u" + strconvItoaLocal(i),
			Value: "LootSecret" + strconvItoaLocal(i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Pivots(task.ID).Upsert(ctx, db.TaskPivotInput{
		FromHost: "10.9.0.1", ToCIDR: "10.9.1.0/24", Method: "socks",
		Proxy: "socks5://user:ProxySecret@10.9.0.1:1080",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Sessions(task.ID).Upsert(ctx, db.TaskSessionInput{
		Proto: "smb", Host: "10.9.0.1", Identity: "u0", Status: "open",
	}); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ov := ts.campaignOverview(ctx)
	if ov == nil {
		t.Fatal("overview is nil with campaign data present")
	}
	raw, _ := json.Marshal(ov)
	s := string(raw)
	for _, secret := range []string{"LootSecret", "ProxySecret"} {
		if strings.Contains(s, secret) {
			t.Fatalf("overview leaked %q: %s", secret, s)
		}
	}
	if strings.Contains(s, `"value"`) {
		t.Fatalf("overview has a value key: %s", s)
	}
	if strings.Contains(s, `"proxy"`) {
		t.Fatalf("overview has a proxy key: %s", s)
	}
	for _, want := range []string{`"value_set":true`, `"proxy_set":true`, `"loot_truncated":3`, `"has_shell":false`} {
		if !strings.Contains(s, want) {
			t.Fatalf("overview missing %s: %s", want, s)
		}
	}
}

func TestCampaignOverviewReportsReadFailure(t *testing.T) {
	// No database: the read fails, and the block must say so instead of looking
	// like an empty campaign.
	ts := NewToolSet(&db.ExplorationStore{}, "planner")
	ts.SetTaskID(1)
	ov := ts.campaignOverview(context.Background())
	if ov == nil {
		t.Fatal("overview is nil when reads fail")
	}
	raw, _ := json.Marshal(ov)
	if !strings.Contains(string(raw), `"campaign_error"`) {
		t.Fatalf("read failure was silent: %s", raw)
	}
	if campaignHasContent(ov) {
		t.Fatalf("a failed read counted as campaign content: %s", raw)
	}
}

func strconvItoaLocal(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
