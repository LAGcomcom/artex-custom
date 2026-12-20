package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TaskLoot is one piece of material the engagement collected that is not a
// login account: an NTLM hash, a Kerberos ticket, an SSH key, a certificate, a
// captured cookie or token, an API key. Test accounts stay in task_credentials;
// everything else that "we hold this and can use it" lives here.
//
// The value is sealed at rest with the same secret box as a credential password
// (db/secrets.go). value_hash is the SHA-256 of the plaintext, so re-collecting
// the same material collapses onto one row: a sealed value carries a random
// nonce and cannot be the uniqueness key.
type TaskLoot struct {
	ID       int64  `json:"id"`
	TaskID   int64  `json:"task_id"`
	Kind     string `json:"kind"`
	Host     string `json:"host,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Username string `json:"username,omitempty"`
	Value    string `json:"value"`
	// ValueSet reports that a value exists without carrying it. A metadata read
	// (WithValues=false) leaves Value empty and sets this from the column, so a
	// caller can say "secret stored" without decrypting anything.
	ValueSet  bool      `json:"value_set,omitempty"`
	Source    string    `json:"source"`
	UsableFor string    `json:"usable_for,omitempty"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TaskLootInput is one upsert accepted by loot_add.
type TaskLootInput struct {
	Kind           string `json:"kind"`
	Host           string `json:"host,omitempty"`
	Domain         string `json:"domain,omitempty"`
	Username       string `json:"username,omitempty"`
	Value          string `json:"value"`
	Source         string `json:"source,omitempty"`
	UsableFor      string `json:"usable_for,omitempty"`
	Note           string `json:"note,omitempty"`
	EvidenceNodeID *int64 `json:"evidence_node_id,omitempty"`
}

// taskLootKinds mirrors the CHECK on task_loot.kind. It is validated in Go as
// well so the error names the accepted values instead of a constraint name.
var taskLootKinds = map[string]bool{
	"password": true, "ntlm": true, "netntlm": true, "sha1": true, "sha512": true,
	"kerberos_ticket": true, "ssh_key": true, "certificate": true,
	"cookie": true, "token": true, "api_key": true, "other": true,
}

// TaskLootKinds returns the accepted loot kinds, in a stable order.
func TaskLootKinds() []string {
	return []string{
		"password", "ntlm", "netntlm", "sha1", "sha512", "kerberos_ticket",
		"ssh_key", "certificate", "cookie", "token", "api_key", "other",
	}
}

// LootStore operates on one task's collected material.
type LootStore struct {
	db     *DB
	taskID int64
}

func (d *DB) Loot(taskID int64) *LootStore { return &LootStore{db: d, taskID: taskID} }

// Loot mirrors the credential tools' thin-wrapper pattern: the ToolSet already
// holds the task's exploration store, so no extra server wiring is needed.
func (s *ExplorationStore) Loot(taskID int64) *LootStore { return s.db.Loot(taskID) }

func (s *LootStore) TaskID() int64 { return s.taskID }

func (in TaskLootInput) normalize() (TaskLootInput, error) {
	in.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	in.Host = strings.ToLower(strings.TrimSpace(in.Host))
	in.Domain = strings.TrimSpace(in.Domain)
	in.Username = strings.TrimSpace(in.Username)
	in.UsableFor = strings.TrimSpace(in.UsableFor)
	in.Note = strings.TrimSpace(in.Note)
	if !taskLootKinds[in.Kind] {
		return in, fmt.Errorf("kind must be one of %s", strings.Join(TaskLootKinds(), ", "))
	}
	if strings.TrimSpace(in.Value) == "" {
		return in, errors.New("value is required: record the material itself, not a reference to it")
	}
	if in.Source != "user" {
		in.Source = "agent"
	}
	return in, nil
}

// lootValueHash is the plaintext digest that makes a re-collected value an
// upsert rather than a second row.
func lootValueHash(kind, value string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + value))
	return hex.EncodeToString(sum[:])
}

// Upsert stores one piece of material. The same (task, kind, host, domain,
// username, value) updates the existing row in place, so a worker that collects
// the same hash twice does not create a duplicate.
func (s *LootStore) Upsert(ctx context.Context, in TaskLootInput) (*TaskLoot, error) {
	if s.taskID <= 0 {
		return nil, errors.New("loot requires a task id")
	}
	in, err := in.normalize()
	if err != nil {
		return nil, err
	}
	if in.EvidenceNodeID != nil {
		if err := CheckTaskNode(ctx, s.db, s.taskID, *in.EvidenceNodeID); err != nil {
			return nil, err
		}
	}
	sealed, err := sealSecret(colLootValue, in.Value)
	if err != nil {
		return nil, err
	}
	var l TaskLoot
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO task_loot (task_id, kind, host, domain, username, value, value_hash, source, usable_for, note, evidence_node_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT (task_id, kind, host, domain, username, value_hash) DO UPDATE
		SET usable_for = CASE WHEN EXCLUDED.usable_for = '' THEN task_loot.usable_for ELSE EXCLUDED.usable_for END,
		    note = CASE WHEN EXCLUDED.note = '' THEN task_loot.note ELSE EXCLUDED.note END,
		    evidence_node_id = COALESCE(EXCLUDED.evidence_node_id, task_loot.evidence_node_id),
		    updated_at = now()
		RETURNING id, task_id, kind, host, domain, username, value, source, usable_for, note, created_at, updated_at`,
		s.taskID, in.Kind, in.Host, in.Domain, in.Username, sealed, lootValueHash(in.Kind, in.Value),
		in.Source, in.UsableFor, in.Note, in.EvidenceNodeID).
		Scan(&l.ID, &l.TaskID, &l.Kind, &l.Host, &l.Domain, &l.Username, &l.Value, &l.Source, &l.UsableFor, &l.Note, &l.CreatedAt, &l.UpdatedAt)
	if err != nil {
		return nil, err
	}
	l.Value = in.Value
	l.ValueSet = in.Value != ""
	return &l, nil
}

// TaskLootListOptions selects one page of loot. WithValues decides whether the
// value column is read and decrypted at all: a prompt-sized listing must not
// pull every secret on the way to printing "secret stored".
type TaskLootListOptions struct {
	Kind       string
	Host       string
	Limit      int
	WithValues bool
}

// lootListMaxLimit caps one page. Limit <= 0 means "no LIMIT clause", which only
// the compatibility wrapper uses.
const lootListMaxLimit = 1000

// ListOptions returns the task's material, newest first, optionally filtered by
// kind and host. WithValues=false never selects or decrypts the value column: it
// reads "value IS NOT NULL AND value <> ”" as value_set instead, so the read
// works even when the at-rest key is unavailable.
func (s *LootStore) ListOptions(ctx context.Context, opt TaskLootListOptions) ([]TaskLoot, error) {
	if s == nil || !s.db.ready() {
		return nil, errors.New("loot store is not connected")
	}
	if s.taskID <= 0 {
		return nil, errors.New("loot requires a task id")
	}
	kind := strings.ToLower(strings.TrimSpace(opt.Kind))
	host := strings.ToLower(strings.TrimSpace(opt.Host))
	valueColumn := "'' AS value, (value IS NOT NULL AND value <> '') AS value_set"
	if opt.WithValues {
		valueColumn = "value, (value IS NOT NULL AND value <> '') AS value_set"
	}
	q := `SELECT id, task_id, kind, host, domain, username, ` + valueColumn + `, source, usable_for, note, created_at, updated_at
		FROM task_loot WHERE task_id = $1`
	args := []any{s.taskID}
	if kind != "" && kind != "all" {
		if !taskLootKinds[kind] {
			return nil, fmt.Errorf("kind must be one of %s", strings.Join(TaskLootKinds(), ", "))
		}
		args = append(args, kind)
		q += fmt.Sprintf(" AND kind = $%d", len(args))
	}
	if host != "" {
		args = append(args, host)
		q += fmt.Sprintf(" AND host = $%d", len(args))
	}
	q += " ORDER BY id DESC"
	if opt.Limit > 0 {
		limit := opt.Limit
		if limit > lootListMaxLimit {
			limit = lootListMaxLimit
		}
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskLoot{}
	for rows.Next() {
		var l TaskLoot
		var raw string
		if err := rows.Scan(&l.ID, &l.TaskID, &l.Kind, &l.Host, &l.Domain, &l.Username, &raw, &l.ValueSet, &l.Source, &l.UsableFor, &l.Note, &l.CreatedAt, &l.UpdatedAt); err != nil {
			return nil, err
		}
		if opt.WithValues && raw != "" {
			if l.Value, err = openSecret(colLootValue, raw); err != nil {
				return nil, err
			}
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// Count reports how many rows match, without reading any of them. Callers use it
// to say how much is left behind a truncated page.
func (s *LootStore) Count(ctx context.Context, kind, host string) (int, error) {
	if s == nil || !s.db.ready() {
		return 0, errors.New("loot store is not connected")
	}
	if s.taskID <= 0 {
		return 0, errors.New("loot requires a task id")
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	host = strings.ToLower(strings.TrimSpace(host))
	q := `SELECT count(*) FROM task_loot WHERE task_id = $1`
	args := []any{s.taskID}
	if kind != "" && kind != "all" {
		if !taskLootKinds[kind] {
			return 0, fmt.Errorf("kind must be one of %s", strings.Join(TaskLootKinds(), ", "))
		}
		args = append(args, kind)
		q += fmt.Sprintf(" AND kind = $%d", len(args))
	}
	if host != "" {
		args = append(args, host)
		q += fmt.Sprintf(" AND host = $%d", len(args))
	}
	var n int
	err := s.db.QueryRowContext(ctx, q, args...).Scan(&n)
	return n, err
}

// List is the compatibility wrapper: the historical callers expect decrypted
// values and an unbounded page.
func (s *LootStore) List(ctx context.Context, kind, host string) ([]TaskLoot, error) {
	return s.ListOptions(ctx, TaskLootListOptions{Kind: kind, Host: host, WithValues: true})
}

// Get reads one entry, scoped to this task.
func (s *LootStore) Get(ctx context.Context, id int64) (*TaskLoot, error) {
	var l TaskLoot
	var value string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, task_id, kind, host, domain, username, value, source, usable_for, note, created_at, updated_at
		FROM task_loot WHERE id = $1 AND task_id = $2`, id, s.taskID).
		Scan(&l.ID, &l.TaskID, &l.Kind, &l.Host, &l.Domain, &l.Username, &value, &l.Source, &l.UsableFor, &l.Note, &l.CreatedAt, &l.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, errors.New("loot not found")
	}
	if err != nil {
		return nil, err
	}
	if l.Value, err = openSecret(colLootValue, value); err != nil {
		return nil, err
	}
	return &l, nil
}

// Delete removes one entry; taskID scopes the delete so a stale request cannot
// cross tasks.
func (s *LootStore) Delete(ctx context.Context, id int64) error {
	tag, err := s.db.ExecContext(ctx, `DELETE FROM task_loot WHERE id = $1 AND task_id = $2`, id, s.taskID)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return errors.New("loot not found")
	}
	return nil
}

// CheckTaskNode verifies that a node id belongs to this task's exploration.
// Shared by the campaign-layer stores: a node from a linked task is read-only
// and cannot establish this task's state.
func CheckTaskNode(ctx context.Context, d *DB, taskID, nodeID int64) error {
	if nodeID <= 0 {
		return nil
	}
	var n int
	err := d.QueryRowContext(ctx, `
		SELECT 1 FROM exploration_nodes n
		JOIN tasks t ON t.exploration_id = n.exploration_id
		WHERE n.id = $1 AND t.id = $2`, nodeID, taskID).Scan(&n)
	if err == sql.ErrNoRows {
		return fmt.Errorf("evidence_node_id %d does not belong to task %d", nodeID, taskID)
	}
	return err
}
