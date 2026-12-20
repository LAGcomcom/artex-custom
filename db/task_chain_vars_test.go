package db

import (
	"context"
	"strings"
	"testing"
)

// The chain var table is what makes a resumed chain stop re-asking for a path it
// already learned: a second call sees the first call's values, and a later value
// overwrites in place instead of piling up rows.
func TestChainVarsRoundTripAndOverwrite(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()

	if err := d.SaveChainVars(ctx, taskID, "redis-to-shell", "10.0.0.9:6379", map[string]string{
		"WRITE_DIR":     "/var/spool/cron",
		"REDIS_DIR":     "/var/lib/redis",
		"WEBSHELL_NAME": "x.php",
	}, ChainVarSourceAgent); err != nil {
		t.Fatal(err)
	}

	values, sources, err := d.ChainVars(ctx, taskID, "redis-to-shell", "10.0.0.9:6379")
	if err != nil {
		t.Fatal(err)
	}
	if values["WRITE_DIR"] != "/var/spool/cron" || values["REDIS_DIR"] != "/var/lib/redis" {
		t.Fatalf("round trip = %v", values)
	}
	if sources["WRITE_DIR"] != ChainVarSourceAgent {
		t.Fatalf("source = %q", sources["WRITE_DIR"])
	}

	// Same key, new value: one row, the new value.
	if err := d.SaveChainVars(ctx, taskID, "redis-to-shell", "10.0.0.9:6379", map[string]string{
		"WRITE_DIR": "/root/.ssh",
	}, ChainVarSourceAgent); err != nil {
		t.Fatal(err)
	}
	values, _, err = d.ChainVars(ctx, taskID, "redis-to-shell", "10.0.0.9:6379")
	if err != nil {
		t.Fatal(err)
	}
	if values["WRITE_DIR"] != "/root/.ssh" {
		t.Fatalf("overwrite = %q", values["WRITE_DIR"])
	}
	var n int
	if err := d.QueryRow("SELECT count(*) FROM task_chain_vars WHERE task_id=$1", taskID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("rows = %d, want 3 (one per variable)", n)
	}

	// Another target is another scope: the same chain never reuses a host's path.
	other, _, err := d.ChainVars(ctx, taskID, "redis-to-shell", "10.0.0.10:6379")
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 0 {
		t.Fatalf("a second target inherited %v", other)
	}
}

func TestChainVarNamesAndValuesAreNormalized(t *testing.T) {
	if got := NormalizeChainVarName("{{ WRITE_DIR }}"); got != "WRITE_DIR" {
		t.Fatalf("brace-wrapped name = %q", got)
	}
	if got := NormalizeChainVarName("WRITE DIR"); got != "" {
		t.Fatalf("a name that cannot match a placeholder must be refused, got %q", got)
	}
	if got := NormalizeChainVarName("WEBSHELL-NAME"); got != "WEBSHELL-NAME" {
		t.Fatalf("dash name = %q", got)
	}

	long := strings.Repeat("a", ChainVarMaxValueRunes+50)
	if got := capChainVarValue(long); len([]rune(got)) != ChainVarMaxValueRunes {
		t.Fatalf("long value runes = %d", len([]rune(got)))
	}

	d, taskID := campaignFixture(t)
	ctx := context.Background()
	if err := d.SaveChainVars(ctx, taskID, "mysql-to-shell", "10.0.0.9:3306", map[string]string{
		"":             "ignored",
		"DOCROOT":      "   ",
		"{{WEB_PATH}}": "/x.php",
	}, ChainVarSourceAgent); err != nil {
		t.Fatal(err)
	}
	values, _, err := d.ChainVars(ctx, taskID, "mysql-to-shell", "10.0.0.9:3306")
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 1 || values["WEB_PATH"] != "/x.php" {
		t.Fatalf("values = %v, want only WEB_PATH", values)
	}
}
