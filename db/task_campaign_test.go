package db

import (
	"context"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
)

// The campaign layer stores are the execution detail behind the attack state
// graph: loot is material, sessions are footholds, pivots are reachability. Each
// is task-scoped, secrets are sealed at rest, and re-recording the same thing
// updates one row instead of piling up duplicates.

func campaignFixture(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// The suite's fixed key (testSecretKey, set by TestMain) keeps every row in the
	// shared test database decryptable: a generated key would seal rows that the
	// next test cannot open.
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		d.Close()
		t.Fatalf("InitSecrets: %v", err)
	}
	task, err := d.CreateTask("campaign fixture", "hold a foothold", nil, 0, 0)
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.Exec(`DELETE FROM tasks WHERE id = $1`, task.ID)
		d.Close()
	})
	return d, task.ID
}

func TestLootUpsertSealsAndDeduplicates(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.Loot(taskID)

	first, err := store.Upsert(ctx, TaskLootInput{
		Kind: "ntlm", Host: "10.0.0.5", Domain: "corp.local", Username: "admin",
		Value:     "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
		UsableFor: "pass-the-hash on 445",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == 0 || first.Value == "" {
		t.Fatalf("loot = %+v", first)
	}

	// The same material again updates one row, not two.
	again, err := store.Upsert(ctx, TaskLootInput{
		Kind: "ntlm", Host: "10.0.0.5", Domain: "corp.local", Username: "admin",
		Value: "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
		Note:  "collected twice",
	})
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != first.ID {
		t.Fatalf("re-record created a second row: %d != %d", again.ID, first.ID)
	}
	list, err := store.List(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("list = %d entries, want 1", len(list))
	}

	// The stored column is ciphertext; the tool-facing value is decrypted.
	var rawValue string
	if err := d.QueryRow(`SELECT value FROM task_loot WHERE id = $1`, first.ID).Scan(&rawValue); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rawValue, "enc:v1:") {
		t.Fatalf("task_loot.value is not sealed: %q", rawValue)
	}
	if list[0].Value != first.Value {
		t.Fatalf("decrypted value = %q, want %q", list[0].Value, first.Value)
	}
}

func TestLootRejectsEmptyValueAndBadKind(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.Loot(taskID)
	if _, err := store.Upsert(ctx, TaskLootInput{Kind: "ntlm", Value: "  "}); err == nil {
		t.Fatal("empty value accepted")
	}
	if _, err := store.Upsert(ctx, TaskLootInput{Kind: "not-a-kind", Value: "x"}); err == nil {
		t.Fatal("unknown kind accepted")
	}
}

func TestSessionUpsertAndLifecycle(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.Sessions(taskID)

	s, err := store.Upsert(ctx, TaskSessionInput{
		Proto: "smb", Host: "10.0.0.5", Port: 445, Identity: `corp.local\svc_backup`,
		Privilege: "admin", ShellSessionID: "s3",
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.Status != "open" || s.ShellSessionID != "s3" {
		t.Fatalf("session = %+v", s)
	}

	// Re-authenticating to the same foothold updates it in place.
	again, err := store.Upsert(ctx, TaskSessionInput{
		Proto: "smb", Host: "10.0.0.5", Port: 445, Identity: `corp.local\svc_backup`,
		Status: "open",
	})
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != s.ID {
		t.Fatalf("second session row: %d != %d", again.ID, s.ID)
	}
	// An empty shell_session_id keeps the existing handle.
	if again.ShellSessionID != "s3" {
		t.Fatalf("shell handle lost on re-upsert: %q", again.ShellSessionID)
	}

	if err := store.SetStatus(ctx, s.ID, "lost", "host rebooted"); err != nil {
		t.Fatal(err)
	}
	got, err := store.List(ctx, "lost")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Notes != "host rebooted" {
		t.Fatalf("list(lost) = %+v", got)
	}
	if err := store.SetStatus(ctx, s.ID, "bogus", ""); err == nil {
		t.Fatal("invalid status accepted")
	}
	if err := store.AttachShell(ctx, s.ID, "s9"); err != nil {
		t.Fatal(err)
	}
	if all, _ := store.List(ctx, "all"); all[0].ShellSessionID != "s9" {
		t.Fatalf("attach failed: %+v", all[0])
	}
}

func TestSessionRejectsUnknownProto(t *testing.T) {
	d, taskID := campaignFixture(t)
	if _, err := d.Sessions(taskID).Upsert(context.Background(), TaskSessionInput{Proto: "telnet", Host: "h"}); err == nil {
		t.Fatal("unknown proto accepted")
	}
}

func TestPivotUpsertSealsProxy(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.Pivots(taskID)

	p, err := store.Upsert(ctx, TaskPivotInput{
		FromHost: "10.0.0.5", ToCIDR: "10.0.1.0/24", Method: "socks",
		Proxy: "socks5://user:pass@10.0.0.5:1080",
	})
	if err != nil {
		t.Fatal(err)
	}
	var rawProxy string
	if err := d.QueryRow(`SELECT proxy FROM task_pivots WHERE id = $1`, p.ID).Scan(&rawProxy); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rawProxy, "enc:v1:") {
		t.Fatalf("task_pivots.proxy is not sealed: %q", rawProxy)
	}
	list, err := store.List(ctx, "active")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Proxy != "socks5://user:pass@10.0.0.5:1080" {
		t.Fatalf("pivot = %+v", list)
	}
	if err := store.SetStatus(ctx, p.ID, "stale", ""); err != nil {
		t.Fatal(err)
	}
	if active, _ := store.List(ctx, "active"); len(active) != 0 {
		t.Fatalf("stale pivot still active: %+v", active)
	}
}

func TestAuthzMatrixRecordAndSummary(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.AuthzMatrix(taskID)

	if _, err := store.Record(ctx, TaskAuthzInput{
		Identity: "userA", Method: "GET", URL: "https://app.test/api/users/7", Status: 200,
		Verdict: "allowed", BaselineIdentity: "userB",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Record(ctx, TaskAuthzInput{
		Identity: "userB", Method: "GET", URL: "https://app.test/api/users/7", Status: 200,
		Verdict: "different", ObjectOwner: "userA",
	}); err != nil {
		t.Fatal(err)
	}
	// The same cell re-tested replaces its verdict.
	if _, err := store.Record(ctx, TaskAuthzInput{
		Identity: "userA", Method: "GET", URL: "https://app.test/api/users/7", Status: 403,
		Verdict: "denied",
	}); err != nil {
		t.Fatal(err)
	}
	all, err := store.List(ctx, "all", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("matrix = %d cells, want 2 (one per identity)", len(all))
	}
	sum, err := store.Summary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != 2 || sum.URLs != 1 || sum.Identities != 2 {
		t.Fatalf("summary = %+v", sum)
	}
	if sum.ByVerdict["denied"] != 1 || sum.ByVerdict["different"] != 1 {
		t.Fatalf("by_verdict = %+v", sum.ByVerdict)
	}
	if len(sum.Different) != 1 || sum.Different[0].ObjectOwner != "userA" {
		t.Fatalf("leads = %+v", sum.Different)
	}
	if _, err := store.Record(ctx, TaskAuthzInput{Identity: "x", URL: "u", Verdict: "maybe"}); err == nil {
		t.Fatal("invalid verdict accepted")
	}
}

func TestAttackStateLootEntity(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	loot, err := d.Loot(taskID).Upsert(ctx, TaskLootInput{Kind: "password", Username: "u", Value: "p"})
	if err != nil {
		t.Fatal(err)
	}
	store := d.AttackState(taskID)
	key := "loot:" + strconv.FormatInt(loot.ID, 10)
	if _, _, err := store.Upsert(ctx, []AttackEntityInput{
		{Kind: AttackKindLoot, Key: key, LootID: &loot.ID},
	}, nil); err != nil {
		t.Fatal(err)
	}
	o, err := store.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Entities) != 1 || o.Entities[0].Kind != AttackKindLoot || o.Entities[0].LootID == nil {
		t.Fatalf("overview = %+v", o.Entities)
	}
	// A loot entity without loot_id is refused, and a mismatched key too.
	if _, _, err := store.Upsert(ctx, []AttackEntityInput{{Kind: AttackKindLoot, Key: "loot:999999"}}, nil); err == nil {
		t.Fatal("loot entity without loot_id accepted")
	}
	if _, _, err := store.Upsert(ctx, []AttackEntityInput{{Kind: AttackKindLoot, Key: "loot:1", LootID: &loot.ID}}, nil); err == nil {
		t.Fatal("mismatched loot key accepted")
	}
}
