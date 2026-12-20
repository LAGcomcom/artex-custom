package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TaskWebshell is one web foothold the engagement holds: a URL, the material that
// opens it, the shell type it speaks, and whether it was still alive last time
// anyone looked.
//
// It is separated from task_sessions because a web shell is not a protocol
// session — there is no port to connect to, no PTY handle, and its "identity" is a
// password rather than an account. It is separated from task_loot because loot is
// material, not a place: the value of a web shell is the endpoint plus the ability
// to act through it, which is what the next worker turn needs.
type TaskWebshell struct {
	ID            int64      `json:"id"`
	TaskID        int64      `json:"task_id"`
	URL           string     `json:"url"`
	ShellType     string     `json:"shell_type"`
	Password      string     `json:"password,omitempty"`
	Key           string     `json:"key,omitempty"`
	ParamName     string     `json:"param_name,omitempty"`
	Host          string     `json:"host,omitempty"`
	Privilege     string     `json:"privilege,omitempty"`
	Status        string     `json:"status"`
	LastCheckedAt *time.Time `json:"last_checked_at,omitempty"`
	Notes         string     `json:"notes,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// TaskWebshellInput is one upsert accepted by webshell_add.
type TaskWebshellInput struct {
	URL            string `json:"url"`
	ShellType      string `json:"shell_type,omitempty"`
	Password       string `json:"password,omitempty"`
	Key            string `json:"key,omitempty"`
	ParamName      string `json:"param_name,omitempty"`
	Host           string `json:"host,omitempty"`
	Privilege      string `json:"privilege,omitempty"`
	Status         string `json:"status,omitempty"`
	Notes          string `json:"notes,omitempty"`
	EvidenceNodeID *int64 `json:"evidence_node_id,omitempty"`
}

// TaskWebshellTypes mirrors the CHECK on task_webshells.shell_type.
func TaskWebshellTypes() []string {
	return []string{"antsword", "behinder", "godzilla", "webshell", "custom"}
}

var taskWebshellTypeSet = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range TaskWebshellTypes() {
		m[k] = true
	}
	return m
}()

var taskWebshellStatuses = map[string]bool{"alive": true, "dead": true, "untested": true}

// WebshellStore operates on one task's web footholds.
type WebshellStore struct {
	db     *DB
	taskID int64
}

func (d *DB) Webshells(taskID int64) *WebshellStore { return &WebshellStore{db: d, taskID: taskID} }

func (s *ExplorationStore) Webshells(taskID int64) *WebshellStore { return s.db.Webshells(taskID) }

func (s *WebshellStore) TaskID() int64 { return s.taskID }

func (in TaskWebshellInput) normalize() (TaskWebshellInput, error) {
	in.URL = strings.TrimSpace(in.URL)
	in.ShellType = strings.ToLower(strings.TrimSpace(in.ShellType))
	in.Host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(in.Host, ".")))
	in.Privilege = strings.TrimSpace(in.Privilege)
	in.ParamName = strings.TrimSpace(in.ParamName)
	in.Notes = strings.TrimSpace(in.Notes)
	if in.URL == "" {
		return in, errors.New("url is required: the address the shell answers on")
	}
	if in.ShellType == "" {
		in.ShellType = "webshell"
	}
	if !taskWebshellTypeSet[in.ShellType] {
		return in, fmt.Errorf("shell_type must be one of %s", strings.Join(TaskWebshellTypes(), ", "))
	}
	in.Status = strings.ToLower(strings.TrimSpace(in.Status))
	if in.Status == "" {
		in.Status = "untested"
	}
	if !taskWebshellStatuses[in.Status] {
		return in, errors.New("status must be alive, dead or untested")
	}
	return in, nil
}

// Upsert records one web shell. The same (task, url, shell_type) updates the row
// in place, so re-uploading over a dead shell does not create a second entry; an
// empty password/key keeps the stored value.
func (s *WebshellStore) Upsert(ctx context.Context, in TaskWebshellInput) (*TaskWebshell, error) {
	if s.taskID <= 0 {
		return nil, errors.New("webshells require a task id")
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
	sealedPass, err := sealSecret(colWebshellSecret, in.Password)
	if err != nil {
		return nil, err
	}
	sealedKey, err := sealSecret(colWebshellKey, in.Key)
	if err != nil {
		return nil, err
	}
	var out TaskWebshell
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO task_webshells (task_id, url, shell_type, password, key, param_name, host, privilege,
		                            status, notes, evidence_node_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT (task_id, url, shell_type) DO UPDATE
		SET password   = CASE WHEN EXCLUDED.password = '' THEN task_webshells.password ELSE EXCLUDED.password END,
		    key        = CASE WHEN EXCLUDED.key = '' THEN task_webshells.key ELSE EXCLUDED.key END,
		    param_name = CASE WHEN EXCLUDED.param_name = '' THEN task_webshells.param_name ELSE EXCLUDED.param_name END,
		    host       = CASE WHEN EXCLUDED.host = '' THEN task_webshells.host ELSE EXCLUDED.host END,
		    privilege  = CASE WHEN EXCLUDED.privilege = '' THEN task_webshells.privilege ELSE EXCLUDED.privilege END,
		    status     = EXCLUDED.status,
		    evidence_node_id = COALESCE(EXCLUDED.evidence_node_id, task_webshells.evidence_node_id),
		    notes      = CASE WHEN EXCLUDED.notes = '' THEN task_webshells.notes ELSE EXCLUDED.notes END,
		    updated_at = now()
		RETURNING id, task_id, url, shell_type, param_name, host, privilege, status, notes, created_at, updated_at`,
		s.taskID, in.URL, in.ShellType, sealedPass, sealedKey, in.ParamName, in.Host, in.Privilege,
		in.Status, in.Notes, in.EvidenceNodeID).
		Scan(&out.ID, &out.TaskID, &out.URL, &out.ShellType, &out.ParamName, &out.Host, &out.Privilege,
			&out.Status, &out.Notes, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		return nil, err
	}
	out.Password = in.Password
	out.Key = in.Key
	return &out, nil
}

// List returns the task's web shells, alive first then newest. When reveal is
// false the password and key come back empty, so an inventory read never pulls
// secrets into the model context.
func (s *WebshellStore) List(ctx context.Context, status string, reveal bool) ([]TaskWebshell, error) {
	if s.taskID <= 0 {
		return nil, errors.New("webshells require a task id")
	}
	status = strings.ToLower(strings.TrimSpace(status))
	q := `SELECT id, task_id, url, shell_type, password, key, param_name, host, privilege, status,
	             last_checked_at, notes, created_at, updated_at
		FROM task_webshells WHERE task_id = $1`
	args := []any{s.taskID}
	if status != "" && status != "all" {
		if !taskWebshellStatuses[status] {
			return nil, errors.New("status must be alive, dead, untested or all")
		}
		args = append(args, status)
		q += fmt.Sprintf(" AND status = $%d", len(args))
	}
	q += " ORDER BY (status = 'alive') DESC, id DESC"
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskWebshell{}
	for rows.Next() {
		var it TaskWebshell
		var pass, key string
		var checked sql.NullTime
		if err := rows.Scan(&it.ID, &it.TaskID, &it.URL, &it.ShellType, &pass, &key, &it.ParamName,
			&it.Host, &it.Privilege, &it.Status, &checked, &it.Notes, &it.CreatedAt, &it.UpdatedAt); err != nil {
			return nil, err
		}
		if checked.Valid {
			t := checked.Time
			it.LastCheckedAt = &t
		}
		if reveal {
			if it.Password, err = openSecret(colWebshellSecret, pass); err != nil {
				return nil, err
			}
			if it.Key, err = openSecret(colWebshellKey, key); err != nil {
				return nil, err
			}
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// Get reads one web shell with its material, scoped to this task. This is what a
// later round uses to act through the shell it obtained earlier.
func (s *WebshellStore) Get(ctx context.Context, id int64) (*TaskWebshell, error) {
	var it TaskWebshell
	var pass, key string
	var checked sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT id, task_id, url, shell_type, password, key, param_name, host, privilege, status,
		       last_checked_at, notes, created_at, updated_at
		FROM task_webshells WHERE id = $1 AND task_id = $2`, id, s.taskID).
		Scan(&it.ID, &it.TaskID, &it.URL, &it.ShellType, &pass, &key, &it.ParamName, &it.Host,
			&it.Privilege, &it.Status, &checked, &it.Notes, &it.CreatedAt, &it.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("webshell not found")
	}
	if err != nil {
		return nil, err
	}
	if checked.Valid {
		t := checked.Time
		it.LastCheckedAt = &t
	}
	if it.Password, err = openSecret(colWebshellSecret, pass); err != nil {
		return nil, err
	}
	if it.Key, err = openSecret(colWebshellKey, key); err != nil {
		return nil, err
	}
	return &it, nil
}

// SetStatus records a liveness result: the timestamp is what makes "alive" age,
// so a shell nobody has touched for a week does not keep claiming to be alive.
func (s *WebshellStore) SetStatus(ctx context.Context, id int64, status, notes string, stamp bool) error {
	status = strings.ToLower(strings.TrimSpace(status))
	if !taskWebshellStatuses[status] {
		return errors.New("status must be alive, dead or untested")
	}
	q := `UPDATE task_webshells
		SET status = $1,
		    notes = CASE WHEN $2 = '' THEN notes ELSE $2 END,
		    last_checked_at = CASE WHEN $3 THEN now() ELSE last_checked_at END,
		    updated_at = now()
		WHERE id = $4 AND task_id = $5`
	tag, err := s.db.ExecContext(ctx, q, status, strings.TrimSpace(notes), stamp, id, s.taskID)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return errors.New("webshell not found")
	}
	return nil
}

// Delete removes one entry, scoped to this task.
func (s *WebshellStore) Delete(ctx context.Context, id int64) error {
	tag, err := s.db.ExecContext(ctx, `DELETE FROM task_webshells WHERE id = $1 AND task_id = $2`, id, s.taskID)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return errors.New("webshell not found")
	}
	return nil
}
