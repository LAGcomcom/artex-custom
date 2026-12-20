package db

import (
	"context"
	"strings"
	"testing"
)

// A web shell is the foothold a web-only engagement holds. The store must dedupe
// on (url, shell_type), seal the material at rest, keep it out of an inventory
// read, and record liveness with a timestamp.

func webshellFixture(t *testing.T) (*DB, int64) {
	t.Helper()
	return campaignFixture(t)
}

func TestWebshellUpsertSealsAndDeduplicates(t *testing.T) {
	d, taskID := webshellFixture(t)
	ctx := context.Background()
	store := d.Webshells(taskID)

	first, err := store.Upsert(ctx, TaskWebshellInput{
		URL:       "http://10.0.0.9/upload/x.jsp",
		ShellType: "antsword",
		Password:  "s3cret-pass",
		Key:       "k3y-material",
		Host:      "10.0.0.9",
		Privilege: "www-data",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == 0 || first.Password != "s3cret-pass" {
		t.Fatalf("webshell = %+v", first)
	}

	// Row at rest is sealed: the password column must not be the plaintext.
	var raw string
	if err := d.QueryRowContext(ctx, `SELECT password FROM task_webshells WHERE id = $1`, first.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw == "s3cret-pass" || !strings.HasPrefix(raw, secretPrefix) {
		t.Fatalf("password stored in clear: %q", raw)
	}

	// The same (url, shell_type) updates one row; an empty secret keeps the stored one.
	again, err := store.Upsert(ctx, TaskWebshellInput{
		URL:       "http://10.0.0.9/upload/x.jsp",
		ShellType: "antsword",
		Status:    "alive",
	})
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != first.ID {
		t.Fatalf("second upload created row %d, want %d", again.ID, first.ID)
	}
	if again.Status != "alive" {
		t.Fatalf("status = %q, want alive", again.Status)
	}

	var rows int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM task_webshells WHERE task_id = $1`, taskID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("rows = %d, want 1", rows)
	}
}

func TestWebshellListHidesMaterialUntilRevealed(t *testing.T) {
	d, taskID := webshellFixture(t)
	ctx := context.Background()
	store := d.Webshells(taskID)
	if _, err := store.Upsert(ctx, TaskWebshellInput{
		URL: "http://10.0.0.9/a.php", ShellType: "webshell", Password: "pw1", Key: "k1",
	}); err != nil {
		t.Fatal(err)
	}

	hidden, err := store.List(ctx, "all", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(hidden) != 1 || hidden[0].Password != "" || hidden[0].Key != "" {
		t.Fatalf("inventory read leaked material: %+v", hidden)
	}

	shown, err := store.List(ctx, "all", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(shown) != 1 || shown[0].Password != "pw1" || shown[0].Key != "k1" {
		t.Fatalf("reveal read lost material: %+v", shown)
	}

	one, err := store.Get(ctx, shown[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if one.Password != "pw1" {
		t.Fatalf("Get returned %q", one.Password)
	}
}

func TestWebshellStatusStampsTheCheck(t *testing.T) {
	d, taskID := webshellFixture(t)
	ctx := context.Background()
	store := d.Webshells(taskID)
	ws, err := store.Upsert(ctx, TaskWebshellInput{URL: "http://10.0.0.9/s.aspx", ShellType: "behinder"})
	if err != nil {
		t.Fatal(err)
	}
	if ws.Status != "untested" || ws.LastCheckedAt != nil {
		t.Fatalf("new shell = %+v", ws)
	}
	if err := store.SetStatus(ctx, ws.ID, "dead", "404 after the target patched", true); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, ws.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "dead" || got.LastCheckedAt == nil {
		t.Fatalf("after SetStatus = %+v", got)
	}
	if !strings.Contains(got.Notes, "patched") {
		t.Fatalf("notes = %q", got.Notes)
	}
	// An unknown status is rejected rather than stored.
	if err := store.SetStatus(ctx, ws.ID, "maybe", "", true); err == nil {
		t.Fatal("invalid status accepted")
	}
}

func TestWebshellRejectsBadInput(t *testing.T) {
	d, taskID := webshellFixture(t)
	ctx := context.Background()
	store := d.Webshells(taskID)
	if _, err := store.Upsert(ctx, TaskWebshellInput{URL: "  "}); err == nil {
		t.Fatal("empty url accepted")
	}
	if _, err := store.Upsert(ctx, TaskWebshellInput{URL: "http://x/y.jsp", ShellType: "cobalt"}); err == nil {
		t.Fatal("unknown shell type accepted")
	}
	if err := store.Delete(ctx, 999999); err == nil {
		t.Fatal("delete of a missing row reported success")
	}
}
