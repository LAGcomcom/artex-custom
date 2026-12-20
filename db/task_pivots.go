package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TaskPivot is how the engagement reaches a network it was not given directly:
// a SOCKS proxy on a compromised host, an SSH tunnel, a route pushed by a VPN,
// or the session itself when the tooling can chain it. The attack state graph
// records that a pivot exists; this row records how to use it, so a later round
// does not have to rediscover the tunnel.
//
// Proxy may carry userinfo (socks5://user:pass`host:port), so it is sealed at
// rest like every other credential-bearing column (db/secrets.go).
type TaskPivot struct {
	ID       int64  `json:"id"`
	TaskID   int64  `json:"task_id"`
	FromHost string `json:"from_host"`
	ToCIDR   string `json:"to_cidr"`
	Method   string `json:"method"`
	Proxy    string `json:"proxy,omitempty"`
	// ProxySet reports that a proxy URL exists without carrying it (which may
	// embed user:pass). Set by a metadata read; Proxy stays empty there.
	ProxySet     bool      `json:"proxy_set,omitempty"`
	ViaSessionID *int64    `json:"via_session_id,omitempty"`
	Status       string    `json:"status"`
	Notes        string    `json:"notes,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// TaskPivotInput is one upsert accepted by pivot_add.
type TaskPivotInput struct {
	FromHost       string `json:"from_host"`
	ToCIDR         string `json:"to_cidr"`
	Method         string `json:"method,omitempty"`
	Proxy          string `json:"proxy,omitempty"`
	ViaSessionID   *int64 `json:"via_session_id,omitempty"`
	Status         string `json:"status,omitempty"`
	Notes          string `json:"notes,omitempty"`
	EvidenceNodeID *int64 `json:"evidence_node_id,omitempty"`
}

// TaskPivotMethods mirrors the CHECK on task_pivots.method.
func TaskPivotMethods() []string {
	return []string{"socks", "ssh", "vpn", "route", "proxy", "session"}
}

var taskPivotMethodSet = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range TaskPivotMethods() {
		m[k] = true
	}
	return m
}()

var taskPivotStatuses = map[string]bool{"active": true, "stale": true, "closed": true}

// PivotStore operates on one task's reachability records.
type PivotStore struct {
	db     *DB
	taskID int64
}

func (d *DB) Pivots(taskID int64) *PivotStore { return &PivotStore{db: d, taskID: taskID} }

func (s *ExplorationStore) Pivots(taskID int64) *PivotStore { return s.db.Pivots(taskID) }

func (s *PivotStore) TaskID() int64 { return s.taskID }

func (in TaskPivotInput) normalize() (TaskPivotInput, error) {
	in.FromHost = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(in.FromHost, ".")))
	in.ToCIDR = strings.TrimSpace(in.ToCIDR)
	in.Proxy = strings.TrimSpace(in.Proxy)
	in.Notes = strings.TrimSpace(in.Notes)
	in.Method = strings.ToLower(strings.TrimSpace(in.Method))
	if in.Method == "" {
		in.Method = "socks"
	}
	if !taskPivotMethodSet[in.Method] {
		return in, fmt.Errorf("method must be one of %s", strings.Join(TaskPivotMethods(), ", "))
	}
	if in.FromHost == "" {
		return in, errors.New("from_host is required: which foothold the traffic leaves through")
	}
	if in.ToCIDR == "" {
		return in, errors.New("to_cidr is required: which network the pivot reaches")
	}
	in.Status = strings.ToLower(strings.TrimSpace(in.Status))
	if in.Status == "" {
		in.Status = "active"
	}
	if !taskPivotStatuses[in.Status] {
		return in, errors.New("status must be active, stale or closed")
	}
	return in, nil
}

// Upsert records a pivot. The same (task, from_host, to_cidr, method) updates the
// existing row, so a re-established tunnel does not pile up entries.
func (s *PivotStore) Upsert(ctx context.Context, in TaskPivotInput) (*TaskPivot, error) {
	if s.taskID <= 0 {
		return nil, errors.New("pivots require a task id")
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
	if in.ViaSessionID != nil {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM task_sessions WHERE id = $1 AND task_id = $2`,
			*in.ViaSessionID, s.taskID).Scan(&n); err != nil {
			return nil, fmt.Errorf("via_session_id %d does not belong to task %d", *in.ViaSessionID, s.taskID)
		}
	}
	sealed, err := sealSecret(colPivotProxy, in.Proxy)
	if err != nil {
		return nil, err
	}
	var out TaskPivot
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO task_pivots (task_id, from_host, to_cidr, method, proxy, via_session_id, status, evidence_node_id, notes)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (task_id, from_host, to_cidr, method) DO UPDATE
		SET proxy            = CASE WHEN EXCLUDED.proxy = '' THEN task_pivots.proxy ELSE EXCLUDED.proxy END,
		    via_session_id   = COALESCE(EXCLUDED.via_session_id, task_pivots.via_session_id),
		    status           = EXCLUDED.status,
		    evidence_node_id = COALESCE(EXCLUDED.evidence_node_id, task_pivots.evidence_node_id),
		    notes            = CASE WHEN EXCLUDED.notes = '' THEN task_pivots.notes ELSE EXCLUDED.notes END,
		    updated_at       = now()
		RETURNING id, task_id, from_host, to_cidr, method, proxy, via_session_id, status, notes, created_at, updated_at`,
		s.taskID, in.FromHost, in.ToCIDR, in.Method, sealed, in.ViaSessionID, in.Status, in.EvidenceNodeID, in.Notes).
		Scan(&out.ID, &out.TaskID, &out.FromHost, &out.ToCIDR, &out.Method, &out.Proxy,
			&out.ViaSessionID, &out.Status, &out.Notes, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		return nil, err
	}
	out.Proxy = in.Proxy
	out.ProxySet = in.Proxy != ""
	return &out, nil
}

// Get reads one pivot, scoped to this task, with its proxy decrypted. It is the
// single-entry door behind pivot_get; the listing paths never decrypt.
func (s *PivotStore) Get(ctx context.Context, id int64) (*TaskPivot, error) {
	if s.taskID <= 0 {
		return nil, errors.New("pivots require a task id")
	}
	var it TaskPivot
	var proxy string
	var via sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
		SELECT id, task_id, from_host, to_cidr, method, proxy, via_session_id, status, notes, created_at, updated_at
		FROM task_pivots WHERE id = $1 AND task_id = $2`, id, s.taskID).
		Scan(&it.ID, &it.TaskID, &it.FromHost, &it.ToCIDR, &it.Method, &proxy, &via,
			&it.Status, &it.Notes, &it.CreatedAt, &it.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, errors.New("pivot not found")
	}
	if err != nil {
		return nil, err
	}
	if via.Valid {
		it.ViaSessionID = &via.Int64
	}
	it.ProxySet = proxy != ""
	if proxy != "" {
		if it.Proxy, err = openSecret(colPivotProxy, proxy); err != nil {
			return nil, err
		}
	}
	return &it, nil
}

// TaskPivotListOptions selects one page of pivots. WithProxy decides whether the
// sealed proxy column is read: it may contain user:pass, and a listing that only
// needs "a proxy is configured" must not ship it to the model provider.
type TaskPivotListOptions struct {
	Status    string
	Limit     int
	WithProxy bool
}

const pivotListMaxLimit = 1000

// ListOptions returns the task's pivots, active first.
func (s *PivotStore) ListOptions(ctx context.Context, opt TaskPivotListOptions) ([]TaskPivot, error) {
	if s == nil || !s.db.ready() {
		return nil, errors.New("pivot store is not connected")
	}
	if s.taskID <= 0 {
		return nil, errors.New("pivots require a task id")
	}
	status := strings.ToLower(strings.TrimSpace(opt.Status))
	proxyColumn := "'' AS proxy, (proxy IS NOT NULL AND proxy <> '') AS proxy_set"
	if opt.WithProxy {
		proxyColumn = "proxy, (proxy IS NOT NULL AND proxy <> '') AS proxy_set"
	}
	q := `SELECT id, task_id, from_host, to_cidr, method, ` + proxyColumn + `, via_session_id, status, notes, created_at, updated_at
		FROM task_pivots WHERE task_id = $1`
	args := []any{s.taskID}
	if status != "" && status != "all" {
		if !taskPivotStatuses[status] {
			return nil, errors.New("status must be active, stale, closed or all")
		}
		args = append(args, status)
		q += fmt.Sprintf(" AND status = $%d", len(args))
	}
	q += " ORDER BY (status = 'active') DESC, id DESC"
	if opt.Limit > 0 {
		limit := opt.Limit
		if limit > pivotListMaxLimit {
			limit = pivotListMaxLimit
		}
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskPivot{}
	for rows.Next() {
		var it TaskPivot
		var proxy string
		var via sql.NullInt64
		if err := rows.Scan(&it.ID, &it.TaskID, &it.FromHost, &it.ToCIDR, &it.Method, &proxy, &it.ProxySet,
			&via, &it.Status, &it.Notes, &it.CreatedAt, &it.UpdatedAt); err != nil {
			return nil, err
		}
		if via.Valid {
			it.ViaSessionID = &via.Int64
		}
		if opt.WithProxy && proxy != "" {
			if it.Proxy, err = openSecret(colPivotProxy, proxy); err != nil {
				return nil, err
			}
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// Count reports how many pivots match the status filter.
func (s *PivotStore) Count(ctx context.Context, status string) (int, error) {
	if s == nil || !s.db.ready() {
		return 0, errors.New("pivot store is not connected")
	}
	if s.taskID <= 0 {
		return 0, errors.New("pivots require a task id")
	}
	status = strings.ToLower(strings.TrimSpace(status))
	q := `SELECT count(*) FROM task_pivots WHERE task_id = $1`
	args := []any{s.taskID}
	if status != "" && status != "all" {
		if !taskPivotStatuses[status] {
			return 0, errors.New("status must be active, stale, closed or all")
		}
		args = append(args, status)
		q += fmt.Sprintf(" AND status = $%d", len(args))
	}
	var n int
	err := s.db.QueryRowContext(ctx, q, args...).Scan(&n)
	return n, err
}

// List is the compatibility wrapper: decrypted proxy, unbounded page.
func (s *PivotStore) List(ctx context.Context, status string) ([]TaskPivot, error) {
	return s.ListOptions(ctx, TaskPivotListOptions{Status: status, WithProxy: true})
}

// SetStatus moves one pivot's lifecycle, scoped to this task.
func (s *PivotStore) SetStatus(ctx context.Context, id int64, status, notes string) error {
	status = strings.ToLower(strings.TrimSpace(status))
	if !taskPivotStatuses[status] {
		return errors.New("status must be active, stale or closed")
	}
	tag, err := s.db.ExecContext(ctx, `
		UPDATE task_pivots
		SET status = $1, notes = CASE WHEN $2 = '' THEN notes ELSE $2 END, updated_at = now()
		WHERE id = $3 AND task_id = $4`, status, strings.TrimSpace(notes), id, s.taskID)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return errors.New("pivot not found")
	}
	return nil
}
