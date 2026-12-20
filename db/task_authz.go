package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TaskAuthzCell is one cell of the authorization matrix: what one identity got
// for one (method, url). authz_diff answers that question once, inside one worker
// turn; a BOLA/BFLA report needs the whole matrix, with the verdict, so a later
// round can see which cells are still untested and which differ.
//
// Verdict is deliberately coarse. "different" is a lead, not a finding: the
// finding stays a finding node, linked by FindingNodeID once it is proven.
type TaskAuthzCell struct {
	ID               int64     `json:"id"`
	TaskID           int64     `json:"task_id"`
	Identity         string    `json:"identity"`
	Method           string    `json:"method"`
	URL              string    `json:"url"`
	Status           int       `json:"status,omitempty"`
	Verdict          string    `json:"verdict"`
	BaselineIdentity string    `json:"baseline_identity,omitempty"`
	ObjectOwner      string    `json:"object_owner,omitempty"`
	FindingNodeID    *int64    `json:"finding_node_id,omitempty"`
	EvidenceNodeID   *int64    `json:"evidence_node_id,omitempty"`
	Notes            string    `json:"notes,omitempty"`
	ObservedAt       time.Time `json:"observed_at"`
}

// TaskAuthzInput is one cell accepted by authz_matrix_record.
type TaskAuthzInput struct {
	Identity         string `json:"identity"`
	Method           string `json:"method,omitempty"`
	URL              string `json:"url"`
	Status           int    `json:"status,omitempty"`
	Verdict          string `json:"verdict,omitempty"`
	BaselineIdentity string `json:"baseline_identity,omitempty"`
	ObjectOwner      string `json:"object_owner,omitempty"`
	FindingNodeID    *int64 `json:"finding_node_id,omitempty"`
	EvidenceNodeID   *int64 `json:"evidence_node_id,omitempty"`
	Notes            string `json:"notes,omitempty"`
}

// AuthzVerdicts returns the accepted verdicts, in a stable order.
func AuthzVerdicts() []string { return []string{"allowed", "denied", "different", "unknown"} }

var authzVerdictSet = map[string]bool{"allowed": true, "denied": true, "different": true, "unknown": true}

// AuthzStore operates on one task's authorization matrix.
type AuthzStore struct {
	db     *DB
	taskID int64
}

func (d *DB) AuthzMatrix(taskID int64) *AuthzStore { return &AuthzStore{db: d, taskID: taskID} }

func (s *ExplorationStore) AuthzMatrix(taskID int64) *AuthzStore { return s.db.AuthzMatrix(taskID) }

func (s *AuthzStore) TaskID() int64 { return s.taskID }

func (in TaskAuthzInput) normalize() (TaskAuthzInput, error) {
	in.Identity = strings.TrimSpace(in.Identity)
	in.URL = strings.TrimSpace(in.URL)
	in.Method = strings.ToUpper(strings.TrimSpace(in.Method))
	in.Verdict = strings.ToLower(strings.TrimSpace(in.Verdict))
	in.BaselineIdentity = strings.TrimSpace(in.BaselineIdentity)
	in.ObjectOwner = strings.TrimSpace(in.ObjectOwner)
	in.Notes = strings.TrimSpace(in.Notes)
	if in.Identity == "" {
		return in, errors.New("identity is required: which account produced this response")
	}
	if in.URL == "" {
		return in, errors.New("url is required")
	}
	if in.Method == "" {
		in.Method = "GET"
	}
	if in.Verdict == "" {
		in.Verdict = "unknown"
	}
	if !authzVerdictSet[in.Verdict] {
		return in, fmt.Errorf("verdict must be one of %s", strings.Join(AuthzVerdicts(), ", "))
	}
	if in.Status < 0 || in.Status > 599 {
		return in, errors.New("status must be a valid HTTP status code")
	}
	return in, nil
}

// Record upserts one cell. The same (task, identity, method, url) is one cell: a
// re-test replaces its verdict instead of adding a second row, so coverage is
// the row count, not a growing history.
func (s *AuthzStore) Record(ctx context.Context, in TaskAuthzInput) (*TaskAuthzCell, error) {
	if s.taskID <= 0 {
		return nil, errors.New("authz matrix requires a task id")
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
	if in.FindingNodeID != nil {
		if err := CheckTaskNode(ctx, s.db, s.taskID, *in.FindingNodeID); err != nil {
			return nil, err
		}
	}
	var out TaskAuthzCell
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO task_authz_matrix (task_id, identity, method, url, status, verdict,
		                               baseline_identity, object_owner, finding_node_id, evidence_node_id, notes)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT (task_id, identity, method, url) DO UPDATE
		SET status            = EXCLUDED.status,
		    verdict           = EXCLUDED.verdict,
		    baseline_identity = CASE WHEN EXCLUDED.baseline_identity = '' THEN task_authz_matrix.baseline_identity ELSE EXCLUDED.baseline_identity END,
		    object_owner      = CASE WHEN EXCLUDED.object_owner = '' THEN task_authz_matrix.object_owner ELSE EXCLUDED.object_owner END,
		    finding_node_id   = COALESCE(EXCLUDED.finding_node_id, task_authz_matrix.finding_node_id),
		    evidence_node_id  = COALESCE(EXCLUDED.evidence_node_id, task_authz_matrix.evidence_node_id),
		    notes             = CASE WHEN EXCLUDED.notes = '' THEN task_authz_matrix.notes ELSE EXCLUDED.notes END,
		    observed_at       = now()
		RETURNING id, task_id, identity, method, url, status, verdict, baseline_identity,
		          object_owner, finding_node_id, evidence_node_id, notes, observed_at`,
		s.taskID, in.Identity, in.Method, in.URL, in.Status, in.Verdict,
		in.BaselineIdentity, in.ObjectOwner, in.FindingNodeID, in.EvidenceNodeID, in.Notes).
		Scan(&out.ID, &out.TaskID, &out.Identity, &out.Method, &out.URL, &out.Status, &out.Verdict,
			&out.BaselineIdentity, &out.ObjectOwner, &out.FindingNodeID, &out.EvidenceNodeID,
			&out.Notes, &out.ObservedAt)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// List returns the matrix, optionally filtered by verdict and/or url substring.
func (s *AuthzStore) List(ctx context.Context, verdict, urlLike string) ([]TaskAuthzCell, error) {
	return s.ListLimit(ctx, verdict, urlLike, 0)
}

const authzListMaxLimit = 5000

// ListLimit returns one page of the matrix. limit <= 0 means no LIMIT clause.
func (s *AuthzStore) ListLimit(ctx context.Context, verdict, urlLike string, limit int) ([]TaskAuthzCell, error) {
	if s == nil || !s.db.ready() {
		return nil, errors.New("authz store is not connected")
	}
	if s.taskID <= 0 {
		return nil, errors.New("authz matrix requires a task id")
	}
	verdict = strings.ToLower(strings.TrimSpace(verdict))
	urlLike = strings.TrimSpace(urlLike)
	q := `SELECT id, task_id, identity, method, url, status, verdict, baseline_identity,
	          object_owner, finding_node_id, evidence_node_id, notes, observed_at
		FROM task_authz_matrix WHERE task_id = $1`
	args := []any{s.taskID}
	if verdict != "" && verdict != "all" {
		if !authzVerdictSet[verdict] {
			return nil, fmt.Errorf("verdict must be one of %s", strings.Join(AuthzVerdicts(), ", "))
		}
		args = append(args, verdict)
		q += fmt.Sprintf(" AND verdict = $%d", len(args))
	}
	if urlLike != "" {
		args = append(args, "%"+urlLike+"%")
		q += fmt.Sprintf(" AND url ILIKE $%d", len(args))
	}
	q += " ORDER BY url, method, identity"
	if limit > 0 {
		if limit > authzListMaxLimit {
			limit = authzListMaxLimit
		}
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskAuthzCell{}
	for rows.Next() {
		var c TaskAuthzCell
		if err := rows.Scan(&c.ID, &c.TaskID, &c.Identity, &c.Method, &c.URL, &c.Status, &c.Verdict,
			&c.BaselineIdentity, &c.ObjectOwner, &c.FindingNodeID, &c.EvidenceNodeID,
			&c.Notes, &c.ObservedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AuthzSummary reports coverage per verdict, so the planner can tell "no
// authorization tests yet" apart from "tested and every cell denied".
type AuthzSummary struct {
	Total      int            `json:"total"`
	ByVerdict  map[string]int `json:"by_verdict"`
	URLs       int            `json:"urls"`
	Identities int            `json:"identities"`
	// Different lists the cells whose responses differed, newest first: the
	// leads a report should account for. A lead, not a finding.
	Different []TaskAuthzCell `json:"different,omitempty"`
}

// authzSummaryLeads is how many "different" cells the summary carries.
const authzSummaryLeads = 20

func (s *AuthzStore) Summary(ctx context.Context) (*AuthzSummary, error) {
	if s == nil || !s.db.ready() {
		return nil, errors.New("authz store is not connected")
	}
	if s.taskID <= 0 {
		return nil, errors.New("authz matrix requires a task id")
	}
	out := &AuthzSummary{ByVerdict: map[string]int{}}
	rows, err := s.db.QueryContext(ctx, `
		SELECT verdict, count(*) FROM task_authz_matrix WHERE task_id = $1 GROUP BY verdict`, s.taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var verdict string
		var n int
		if err := rows.Scan(&verdict, &n); err != nil {
			rows.Close()
			return nil, err
		}
		out.ByVerdict[verdict] = n
		out.Total += n
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	// Distinct counts cannot be summed across verdict groups, so read them once.
	if err := s.db.QueryRowContext(ctx, `
		SELECT count(DISTINCT url), count(DISTINCT identity)
		FROM task_authz_matrix WHERE task_id = $1`, s.taskID).Scan(&out.URLs, &out.Identities); err != nil {
		return nil, err
	}
	// Read only the 20 leads the summary publishes. Loading the whole matrix to
	// slice it here made every planner prompt read an unbounded table.
	leads, err := s.ListLimit(ctx, "different", "", authzSummaryLeads)
	if err != nil {
		return nil, err
	}
	out.Different = leads
	return out, nil
}
