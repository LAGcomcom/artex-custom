package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// A collection freezes an explicit asset set; attaching it to a task writes one
// task_scope row and snapshots the members into the task test-asset list, without
// touching company attribution or the egress allowlist.
func TestCollectionMembersAndTaskAttachment(t *testing.T) {
	d, as, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	u1 := fmt.Sprintf("https://col-a-%d.example.com", suffix)
	u2 := fmt.Sprintf("https://col-b-%d.example.com", suffix)
	id1, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: u1})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: u2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		deleteAsset(d, id1)
		deleteAsset(d, id2)
	})

	name := fmt.Sprintf("Collection %d", suffix)
	cid, _, err := d.UpsertCollection("  "+name+"  ", `app="nginx"`, "fofa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteCollection(cid) })

	// Re-running the same name (any case/spacing) merges into the same row.
	cid2, prevQuery, err := d.UpsertCollection("  "+strings.ToUpper(name)+"  ", `app="nginx" && country="CN"`, "fofa")
	if prevQuery != `app="nginx"` {
		t.Fatalf("previous query = %q, want the pre-merge value", prevQuery)
	}
	if err != nil {
		t.Fatal(err)
	}
	if cid2 != cid {
		t.Fatalf("same normalized name created a second collection: %d vs %d", cid, cid2)
	}
	c, err := d.GetCollection(cid)
	if err != nil || c == nil {
		t.Fatalf("get collection: %v %v", c, err)
	}
	if c.Query != `app="nginx" && country="CN"` {
		t.Fatalf("query was not refreshed: %q", c.Query)
	}

	if err := d.AddCollectionMembers(cid, []int64{id1, id2, id2, 0}); err != nil {
		t.Fatal(err)
	}
	c, err = d.GetCollection(cid)
	if err != nil {
		t.Fatal(err)
	}
	if c.MemberCount != 2 {
		t.Fatalf("member count = %d, want 2", c.MemberCount)
	}
	all, err := d.ListCollections()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range all {
		if row.ID == cid {
			found = true
			if row.MemberCount != 2 {
				t.Fatalf("list member count = %d, want 2", row.MemberCount)
			}
		}
	}
	if !found {
		t.Fatal("collection missing from ListCollections")
	}

	task, err := d.CreateTaskWithOptions("collection task", "test the collection", TaskCreateOptions{CollectionIDs: []int64{cid}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })

	var storedID int64
	if err := d.QueryRow(`SELECT COALESCE(collection_id,0) FROM task_scope WHERE task_id=$1 AND kind='collection'`, task.ID).Scan(&storedID); err != nil {
		t.Fatal(err)
	}
	if storedID != cid {
		t.Fatalf("task_scope collection_id = %d, want %d", storedID, cid)
	}
	var linked int
	if err := d.QueryRow(`SELECT count(*) FROM task_asset_links WHERE task_id=$1 AND source='collection'`, task.ID).Scan(&linked); err != nil {
		t.Fatal(err)
	}
	if linked != 2 {
		t.Fatalf("collection asset links = %d, want 2", linked)
	}
	scopes, err := as.ListTaskScopeWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var gotName string
	for _, sc := range scopes {
		if sc.Kind == "collection" {
			if sc.CollectionID == nil || *sc.CollectionID != cid {
				t.Fatalf("scope collection id = %v, want %d", sc.CollectionID, cid)
			}
			gotName = sc.CollectionName
		}
	}
	if !strings.EqualFold(gotName, name) {
		t.Fatalf("resolved collection name = %q, want %q (case-insensitive)", gotName, name)
	}
	var approved int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND kind='collection' AND approved_by_operator`, task.ID).Scan(&approved); err != nil {
		t.Fatal(err)
	}
	if approved != 0 {
		t.Fatal("collection scope row must stay unapproved")
	}

	if _, err := d.CreateTaskWithOptions("bad collection", "x", TaskCreateOptions{CollectionIDs: []int64{999999999}}); !errors.Is(err, ErrTaskCollectionNotFound) {
		t.Fatalf("want ErrTaskCollectionNotFound, got %v", err)
	}

	if _, err := d.DeleteCollection(cid); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND kind='collection'`, task.ID).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("task_scope rows after delete = %d, want 0", remaining)
	}
}

// The FOFA API key must be one of the sealed settings, not a clear row.
func TestFofaKeyIsASecretSetting(t *testing.T) {
	c, ok := secretSetting("fofa_key")
	if !ok {
		t.Fatal("fofa_key is not registered as a secret setting")
	}
	if got := c.aad(); got != "settings.fofa_key" {
		t.Fatalf("aad = %q, want settings.fofa_key", got)
	}
	if _, ok := secretSetting("fofa_email"); ok {
		t.Fatal("fofa_email is not a credential and should stay clear")
	}
}

// Collection ids normalize like company ids: positive, deduplicated, capped.
func TestNormalizeTaskCollectionIDs(t *testing.T) {
	got, err := NormalizeTaskCollectionIDs([]int64{3, 1, 3, 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != 3 || got[1] != 1 || got[2] != 2 {
		t.Fatalf("normalize = %v, want [3 1 2]", got)
	}
	if _, err := NormalizeTaskCollectionIDs([]int64{0}); !errors.Is(err, ErrTaskCollectionIDsInvalid) {
		t.Fatalf("zero id: want ErrTaskCollectionIDsInvalid, got %v", err)
	}
	tooMany := make([]int64, MaxTaskCollectionCount+1)
	for i := range tooMany {
		tooMany[i] = int64(i + 1)
	}
	if _, err := NormalizeTaskCollectionIDs(tooMany); !errors.Is(err, ErrTaskCollectionIDsInvalid) {
		t.Fatalf("over the cap: want ErrTaskCollectionIDsInvalid, got %v", err)
	}
}
