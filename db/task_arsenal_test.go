package db

import (
	"context"
	"testing"
)

// The arsenal ledger is what turns the generic payload shelf into this
// engagement's history: same payload against the same host is one row, the later
// verdict wins, and the summary can be read without loading every hit.
func arsenalFixture(t *testing.T) (*DB, int64) {
	t.Helper()
	return campaignFixture(t)
}

func TestArsenalRecordDeduplicatesOnPayloadAndTarget(t *testing.T) {
	d, taskID := arsenalFixture(t)
	ctx := context.Background()
	store := d.Arsenal(taskID)

	first, err := store.Record(ctx, TaskArsenalHitInput{
		ArsenalID: "upload-bypass",
		Name:      "Upload filters: extension, MIME and .htaccess",
		Stack:     "php apache",
		Target:    "http://10.0.0.9",
		Payload:   "filename=x.php.jpg",
		Result:    "failed",
		Evidence:  "415 unsupported media type",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == 0 || first.Result != "failed" {
		t.Fatalf("hit = %+v", first)
	}

	// Same payload, same target: one row, the later verdict.
	again, err := store.Record(ctx, TaskArsenalHitInput{
		ArsenalID: "upload-bypass",
		Target:    "http://10.0.0.9",
		Payload:   "filename=x.php.jpg;type=image/jpeg",
		Result:    "worked",
		Evidence:  "GET /up/x.php?c=id returned uid=33(www-data)",
	})
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != first.ID {
		t.Fatalf("second attempt created row %d, want %d", again.ID, first.ID)
	}
	if again.Result != "worked" {
		t.Fatalf("verdict = %q, want worked", again.Result)
	}
	// The name from the first write survives an update that did not repeat it.
	if again.Name != first.Name {
		t.Fatalf("name = %q, want %q", again.Name, first.Name)
	}

	// A different target is a different row: the same payload can work on one
	// host and fail on another.
	if _, err := store.Record(ctx, TaskArsenalHitInput{ArsenalID: "upload-bypass", Target: "http://10.0.0.10", Result: "unknown"}); err != nil {
		t.Fatal(err)
	}
	hits, err := store.List(ctx, "all")
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("hits = %d, want 2", len(hits))
	}
	if hits[0].Result != "worked" {
		t.Errorf("list does not put worked first: %+v", hits[0])
	}
}

func TestArsenalSummaryCountsAndRejectsBadVerdict(t *testing.T) {
	d, taskID := arsenalFixture(t)
	ctx := context.Background()
	store := d.Arsenal(taskID)
	for i, res := range []string{"worked", "worked", "failed"} {
		if _, err := store.Record(ctx, TaskArsenalHitInput{
			ArsenalID: []string{"upload-bypass", "redis-unauth", "jwt-weak"}[i],
			Target:    "10.0.0.9",
			Result:    res,
		}); err != nil {
			t.Fatal(err)
		}
	}
	sum, err := store.Summary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum["worked"] != 2 || sum["failed"] != 1 || sum["unknown"] != 0 {
		t.Fatalf("summary = %v", sum)
	}
	if _, err := store.Record(ctx, TaskArsenalHitInput{ArsenalID: "x", Result: "probably"}); err == nil {
		t.Fatal("an invalid verdict was accepted")
	}

	if _, err := store.Record(ctx, TaskArsenalHitInput{Result: "worked"}); err == nil {
		t.Fatal("a hit without an arsenal_id was accepted")
	}
	// Filtering by verdict is a query, not a client-side pass.
	worked, err := store.List(ctx, "worked")
	if err != nil {
		t.Fatal(err)
	}
	if len(worked) != 2 {
		t.Fatalf("worked filter returned %d", len(worked))
	}
}
func TestArsenalStatsGroupsByEntry(t *testing.T) {
	d, taskID := arsenalFixture(t)
	ctx := context.Background()
	store := d.Arsenal(taskID)
	rows := []struct {
		id, target, result string
	}{
		{"upload-bypass", "10.0.0.9", "worked"},
		{"upload-bypass", "10.0.0.10", "failed"},
		{"upload-bypass", "10.0.0.11", "unknown"},
		{"redis-unauth", "10.0.0.9", "worked"},
	}
	for _, r := range rows {
		if _, err := store.Record(ctx, TaskArsenalHitInput{ArsenalID: r.id, Target: r.target, Result: r.result}); err != nil {
			t.Fatal(err)
		}
	}
	stats, err := store.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	up := stats["upload-bypass"]
	if up.Worked != 1 || up.Failed != 1 || up.Unknown != 1 {
		t.Fatalf("upload-bypass stats = %+v", up)
	}
	if redis := stats["redis-unauth"]; redis.Worked != 1 {
		t.Fatalf("redis-unauth stats = %+v", redis)
	}
}
