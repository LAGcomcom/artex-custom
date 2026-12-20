package db

import (
	"fmt"
	"testing"
	"time"
)

// A task may link more than one collection. The dedup index uq_task_scope_v2
// keyed on (task_id, kind, domain, net, company_id, value) — all empty for a
// collection row — so the second collection collided and the whole creation
// transaction rolled back. 0055 rebuilt the key with collection_id.
func TestTaskWithTwoCollections(t *testing.T) {
	d, as, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	idA, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: fmt.Sprintf("https://multi-a-%d.example.com", suffix)})
	if err != nil {
		t.Fatal(err)
	}
	idB, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: fmt.Sprintf("https://multi-b-%d.example.com", suffix)})
	if err != nil {
		t.Fatal(err)
	}
	idC, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: fmt.Sprintf("https://multi-c-%d.example.com", suffix)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		deleteAsset(d, idA)
		deleteAsset(d, idB)
		deleteAsset(d, idC)
	})

	cid1, _, err := d.UpsertCollection(fmt.Sprintf("multi one %d", suffix), `app="a"`, "fofa")
	if err != nil {
		t.Fatal(err)
	}
	cid2, _, err := d.UpsertCollection(fmt.Sprintf("multi two %d", suffix), `app="b"`, "fofa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteCollection(cid1)
		_, _ = d.DeleteCollection(cid2)
	})
	if err := d.AddCollectionMembers(cid1, []int64{idA}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddCollectionMembers(cid2, []int64{idB}); err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTaskWithOptions("two collections", "test both", TaskCreateOptions{CollectionIDs: []int64{cid1, cid2}})
	if err != nil {
		t.Fatalf("create a task with two collections: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })

	var scopeRows int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND kind='collection'`, task.ID).Scan(&scopeRows); err != nil {
		t.Fatal(err)
	}
	if scopeRows != 2 {
		t.Fatalf("collection scope rows = %d, want 2", scopeRows)
	}
	var links int
	if err := d.QueryRow(`SELECT count(*) FROM task_asset_links WHERE task_id=$1 AND source='collection'`, task.ID).Scan(&links); err != nil {
		t.Fatal(err)
	}
	if links != 2 {
		t.Fatalf("collection asset links = %d, want 2", links)
	}

	// Archive restore re-inserts the archived scope rows with ON CONFLICT DO
	// NOTHING; before 0055 that silently dropped the second collection.
	restored, err := d.CreateTaskWithOptions("restore target", "x", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, restored.ID) })
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, collection_id) VALUES ($1,'collection',$2), ($1,'collection',$3) ON CONFLICT DO NOTHING`, restored.ID, cid1, cid2); err != nil {
		t.Fatalf("restore insert: %v", err)
	}
	var restoredRows int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND kind='collection'`, restored.ID).Scan(&restoredRows); err != nil {
		t.Fatal(err)
	}
	if restoredRows != 2 {
		t.Fatalf("restored collection rows = %d, want 2 (ON CONFLICT DO NOTHING must not drop one)", restoredRows)
	}

	// The collection contributes a frozen snapshot: a member added to the
	// collection after task creation must not move the task's denominator, and
	// deleting the collection must not shrink it either.
	before, err := as.TaskCoverage(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if before.Denominator != 2 {
		t.Fatalf("coverage denominator = %d, want 2", before.Denominator)
	}
	if err := d.AddCollectionMembers(cid1, []int64{idC}); err != nil {
		t.Fatal(err)
	}
	after, err := as.TaskCoverage(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Denominator != before.Denominator {
		t.Fatalf("denominator moved after a later import: %d -> %d", before.Denominator, after.Denominator)
	}
	if _, err := d.DeleteCollection(cid1); err != nil {
		t.Fatal(err)
	}
	kept, err := as.TaskCoverage(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if kept.Denominator != before.Denominator {
		t.Fatalf("denominator shrank after deleting the collection: %d -> %d", before.Denominator, kept.Denominator)
	}
}
