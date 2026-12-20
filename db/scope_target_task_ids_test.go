package db

import (
	"fmt"
	"testing"
	"time"
)

// TestQueryDSLInScopeIncludesTaskLinkedAssets pins the second membership arm of
// scopeTargetCTE: a task's own collected assets are readable through
// QueryDSLInScope / GetByIDsInScope even when no operator-approved scope row
// covers them yet. Assets belonging only to another task stay invisible.
func TestQueryDSLInScopeIncludesTaskLinkedAssets(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("task-linked scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateTask("other task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupErr(t, "task", d.DeleteTask(task.ID))
		cleanupErr(t, "other task", d.DeleteTask(other.ID))
	})

	stamp := time.Now().UnixNano()
	marker := fmt.Sprintf("linked%d", stamp)
	ownHost := fmt.Sprintf("own%d.invalid", stamp)
	otherHost := fmt.Sprintf("other%d.invalid", stamp)
	var ownID, otherID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,page_title,task_ids,last_seen)
		VALUES ('subdomain',$1,$2,$3,ARRAY[$4]::bigint[],now()) RETURNING id`,
		ownHost, ownHost, marker, task.ID).Scan(&ownID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,page_title,task_ids,last_seen)
		VALUES ('subdomain',$1,$2,$3,ARRAY[$4]::bigint[],now()) RETURNING id`,
		otherHost, otherHost, marker, other.ID).Scan(&otherID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM assets WHERE id IN ($1,$2)`, ownID, otherID)
	})

	got, err := assets.QueryDSLInScope(marker, "", task.ID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != ownID {
		t.Fatalf("QueryDSLInScope returned %+v, want only task-linked asset %d", got, ownID)
	}
	if byID, err := assets.GetByIDsInScope(task.ID, []int64{ownID, otherID}); err != nil {
		t.Fatal(err)
	} else if len(byID) != 1 || byID[0].ID != ownID {
		t.Fatalf("GetByIDsInScope returned %+v, want only task-linked asset %d", byID, ownID)
	}
}
