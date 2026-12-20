package db

import (
	"context"
	"fmt"
	"testing"
)

// The console filter is built from ProtocolEvidenceKinds, so every value it
// publishes must select exactly the rows recorded under it, and a value that is
// not a real proto is an empty filter — not a 500.
func TestProtocolEvidenceKindsFilterRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTask("evidence kinds", "list every proto", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.ProtocolEvidence(task.ID)
	ctx := context.Background()
	for _, kind := range ProtocolEvidenceKinds() {
		if _, err := store.Record(ctx, ProtocolEvidenceInput{
			Proto: kind, Host: "10.0.0.1", Port: 1, Tool: "t", Command: "c", Transcript: "x",
		}); err != nil {
			t.Fatalf("record %s: %v", kind, err)
		}
	}
	for _, kind := range ProtocolEvidenceKinds() {
		rows, err := store.List(ctx, kind, false)
		if err != nil {
			t.Fatalf("list %s: %v", kind, err)
		}
		if len(rows) != 1 || rows[0].Proto != kind {
			t.Fatalf("filter %s returned %d rows (%s)", kind, len(rows), fmt.Sprint(rows))
		}
	}
	unknown, err := store.List(ctx, "not-a-proto", false)
	if err != nil {
		t.Fatalf("an unknown proto must be an empty filter, got error %v", err)
	}
	if len(unknown) != 0 {
		t.Fatalf("unknown proto returned %d rows", len(unknown))
	}
}
