package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Collections are named, explicit-membership sets of assets. A company groups
// assets by a scope RULE and owns them (assets.company_id); a collection freezes
// exactly the assets one collection run produced (asset_collection_members) and
// never touches attribution. The FOFA asset sync writes them, and a task can
// link one at creation (task_scope kind='collection').
//
// A task links a collection for COVERAGE ONLY. The members are snapshotted into
// that task's own task_asset_links (source='collection') when the task is
// created and every coverage / asset-context read resolves the snapshot, never
// this live list. The link carries approved_by_operator=false, so it never
// widens the sandbox egress allowlist: reaching the assets still needs an
// explicit operator approval of domain / IP scope.
type Collection struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Query       string `json:"query"`
	Source      string `json:"source"`
	MemberCount int    `json:"member_count"`
	// TaskRefs counts the tasks that link this collection (task_scope rows).
	// Deleting a referenced collection is refused unless the caller forces it.
	TaskRefs  int       `json:"task_refs"`
	CreatedAt time.Time `json:"created_at"`
}

const collectionColumns = `c.id, c.name, c.query, c.source,
       (SELECT count(*) FROM asset_collection_members m WHERE m.collection_id = c.id),
       (SELECT count(DISTINCT ts.task_id) FROM task_scope ts WHERE ts.kind = 'collection' AND ts.collection_id = c.id),
       c.created_at`

// UpsertCollection creates or updates a collection by normalized name, so
// re-running the same query merges into the same collection. Returns its id and
// the query it carried before ("" for a new row), which callers surface as a
// warning: merging keeps the older members and replaces the query, so the same
// name with a different query is a merge, not a new batch.
func (d *DB) UpsertCollection(name, query, source string) (int64, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return 0, "", fmt.Errorf("collection name is required")
	}
	if source == "" {
		source = "fofa"
	}
	nkey := companyNKey(name)
	prev := ""
	if err := d.QueryRow(`SELECT query FROM asset_collections WHERE nkey=$1`, nkey).Scan(&prev); err != nil && err != sql.ErrNoRows {
		return 0, "", err
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO asset_collections(name, nkey, query, source)
VALUES ($1, $2, $3, $4)
ON CONFLICT (nkey) DO UPDATE SET
    name = EXCLUDED.name,
    query = EXCLUDED.query,
    source = EXCLUDED.source,
    updated_at = now()
RETURNING id`, name, nkey, query, source).Scan(&id)
	return id, prev, err
}

// AddCollectionMembers adds assets to a collection idempotently. Asset ids that
// no longer exist are skipped by the JOIN rather than failing the batch.
func (d *DB) AddCollectionMembers(collectionID int64, assetIDs []int64) error {
	if collectionID <= 0 || len(assetIDs) == 0 {
		return nil
	}
	_, err := d.Exec(`
INSERT INTO asset_collection_members(collection_id, asset_id)
SELECT $1, requested.asset_id
FROM unnest($2::bigint[]) AS requested(asset_id)
JOIN assets a ON a.id = requested.asset_id
ON CONFLICT (collection_id, asset_id) DO NOTHING`, collectionID, assetIDs)
	return err
}

// SaveCollectionBatch writes one import batch atomically: the collection row
// (created or merged by normalized name), its new members, and the member total
// read back after the merge. Without the transaction a failed member write left
// an empty shell behind and still reported a collection; without the read-back
// the caller reported this batch's size while the list showed the merged total.
func (d *DB) SaveCollectionBatch(name, query, source string, assetIDs []int64) (id int64, members int, prevQuery string, err error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, 0, "", err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	name = strings.TrimSpace(name)
	if name == "" {
		err = fmt.Errorf("collection name is required")
		return
	}
	if source == "" {
		source = "fofa"
	}
	nkey := companyNKey(name)
	if qerr := tx.QueryRow(`SELECT query FROM asset_collections WHERE nkey=$1`, nkey).Scan(&prevQuery); qerr != nil && qerr != sql.ErrNoRows {
		err = qerr
		return
	}
	if err = tx.QueryRow(`
INSERT INTO asset_collections(name, nkey, query, source)
VALUES ($1, $2, $3, $4)
ON CONFLICT (nkey) DO UPDATE SET
    name = EXCLUDED.name,
    query = EXCLUDED.query,
    source = EXCLUDED.source,
    updated_at = now()
RETURNING id`, name, nkey, query, source).Scan(&id); err != nil {
		return
	}
	if len(assetIDs) > 0 {
		if _, err = tx.Exec(`
INSERT INTO asset_collection_members(collection_id, asset_id)
SELECT $1, requested.asset_id
FROM unnest($2::bigint[]) AS requested(asset_id)
JOIN assets a ON a.id = requested.asset_id
ON CONFLICT (collection_id, asset_id) DO NOTHING`, id, assetIDs); err != nil {
			return
		}
	}
	if err = tx.QueryRow(`SELECT count(*) FROM asset_collection_members WHERE collection_id=$1`, id).Scan(&members); err != nil {
		return
	}
	err = tx.Commit()
	return
}

// ListCollections returns every collection newest-first with its member count
// and how many tasks link it.
func (d *DB) ListCollections() ([]Collection, error) {
	rows, err := d.Query(`SELECT ` + collectionColumns + `
FROM asset_collections c
ORDER BY c.created_at DESC, c.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Collection{}
	for rows.Next() {
		var c Collection
		if err := rows.Scan(&c.ID, &c.Name, &c.Query, &c.Source, &c.MemberCount, &c.TaskRefs, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetCollection returns one collection by id, or (nil, nil) when it does not exist.
func (d *DB) GetCollection(id int64) (*Collection, error) {
	if id <= 0 {
		return nil, nil
	}
	var c Collection
	err := d.QueryRow(`SELECT `+collectionColumns+`
FROM asset_collections c WHERE c.id = $1`, id).
		Scan(&c.ID, &c.Name, &c.Query, &c.Source, &c.MemberCount, &c.TaskRefs, &c.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// DeleteCollection removes a collection; its members go with it (cascade), and
// any task_scope row referencing it is cascade-deleted as well. The task's
// task_asset_links snapshot stays, so the deleted collection cannot shrink a
// running task's coverage. It reports whether a row was actually deleted.
func (d *DB) DeleteCollection(id int64) (bool, error) {
	if id <= 0 {
		return false, fmt.Errorf("invalid collection id")
	}
	res, err := d.Exec(`DELETE FROM asset_collections WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}
