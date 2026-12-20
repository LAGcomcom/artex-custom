package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TaskSession is a foothold the engagement holds: an SSH shell, an SMB
// connection with a valid credential, an LDAP bind, a database login, a WinRM
// remote shell. The attack state graph can already name a session entity, but an
// entity key alone cannot be executed against — it carries no protocol, port,
// credential binding, or handle on the worker's PTY. This row is that handle.
//
// ShellSessionID names the tmux session inside the task's worker container
// (agent/sandbox_shell.go, shell_open). Status is a lifecycle, not a delete: a
// closed session stays for the record, so the report can state what was held.
type TaskSession struct {
	ID             int64  `json:"id"`
	TaskID         int64  `json:"task_id"`
	Proto          string `json:"proto"`
	Host           string `json:"host"`
	Port           int    `json:"port,omitempty"`
	Identity       string `json:"identity,omitempty"`
	CredentialID   *int64 `json:"credential_id,omitempty"`
	LootID         *int64 `json:"loot_id,omitempty"`
	ShellSessionID string `json:"shell_session_id,omitempty"`
	Privilege      string `json:"privilege,omitempty"`
	Status         string `json:"status"`
	// HasShell is a view field: true only when a PTY/tmux session is attached.
	// Status=open means the authentication succeeded, which is not the same thing;
	// writing to a session without a shell fails, so the reader must see both.
	HasShell  bool      `json:"has_shell"`
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TaskSessionInput is one upsert accepted by session_add.
type TaskSessionInput struct {
	Proto          string `json:"proto"`
	Host           string `json:"host"`
	Port           int    `json:"port,omitempty"`
	Identity       string `json:"identity,omitempty"`
	CredentialID   *int64 `json:"credential_id,omitempty"`
	LootID         *int64 `json:"loot_id,omitempty"`
	ShellSessionID string `json:"shell_session_id,omitempty"`
	Privilege      string `json:"privilege,omitempty"`
	Status         string `json:"status,omitempty"`
	Notes          string `json:"notes,omitempty"`
	EvidenceNodeID *int64 `json:"evidence_node_id,omitempty"`
}

// TaskSessionKinds mirrors the CHECK on task_sessions.proto.
func TaskSessionKinds() []string {
	return []string{
		"ssh", "smb", "winrm", "rdp", "ldap", "mssql", "mysql", "postgres",
		"redis", "vnc", "http", "shell",
	}
}

var taskSessionProtos = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range TaskSessionKinds() {
		m[k] = true
	}
	return m
}()

var taskSessionStatuses = map[string]bool{"open": true, "closed": true, "lost": true}

// taskSessionDefaultPorts is the port a protocol listens on when the caller does
// not know one. It exists so the (task, proto, host, port, identity) unique key
// cannot store the same foothold twice: "smb on host" and "smb on host:445" are
// one session, and a netexec line that names no port lands on the same row as a
// later session_add that does. shell has no default (0 means "no port").
var taskSessionDefaultPorts = map[string]int{
	"ssh": 22, "smb": 445, "winrm": 5985, "rdp": 3389, "ldap": 389,
	"mssql": 1433, "mysql": 3306, "postgres": 5432, "redis": 6379,
	"vnc": 5900, "http": 80,
}

// taskSessionDefaultPort returns the protocol conventional port, or 0 when the
// protocol has none.
func taskSessionDefaultPort(proto string) int {
	if p, ok := taskSessionDefaultPorts[proto]; ok {
		return p
	}
	return 0
}

// SessionStore operates on one task's footholds.
type SessionStore struct {
	db     *DB
	taskID int64
}

func (d *DB) Sessions(taskID int64) *SessionStore { return &SessionStore{db: d, taskID: taskID} }

func (s *ExplorationStore) Sessions(taskID int64) *SessionStore { return s.db.Sessions(taskID) }

func (s *SessionStore) TaskID() int64 { return s.taskID }

func (in TaskSessionInput) normalize() (TaskSessionInput, error) {
	in.Proto = strings.ToLower(strings.TrimSpace(in.Proto))
	in.Host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(in.Host, ".")))
	in.Identity = strings.TrimSpace(in.Identity)
	in.Privilege = strings.TrimSpace(in.Privilege)
	in.Notes = strings.TrimSpace(in.Notes)
	in.ShellSessionID = strings.TrimSpace(in.ShellSessionID)
	if !taskSessionProtos[in.Proto] {
		return in, fmt.Errorf("proto must be one of %s", strings.Join(TaskSessionKinds(), ", "))
	}
	if in.Host == "" {
		return in, errors.New("host is required")
	}
	if in.Port < 0 || in.Port > 65535 {
		return in, errors.New("port must be between 0 and 65535; 0 means the protocol default")
	}
	if in.Port == 0 {
		in.Port = taskSessionDefaultPort(in.Proto)
	}
	in.Status = strings.ToLower(strings.TrimSpace(in.Status))
	if in.Status == "" {
		in.Status = "open"
	}
	if !taskSessionStatuses[in.Status] {
		return in, errors.New("status must be open, closed or lost")
	}
	return in, nil
}

// Upsert records a foothold. The same (task, proto, host, port, identity) updates
// the existing row, so re-authenticating to a host does not pile up sessions; a
// new shell_session_id replaces the old handle.
func (s *SessionStore) Upsert(ctx context.Context, in TaskSessionInput) (*TaskSession, error) {
	if s.taskID <= 0 {
		return nil, errors.New("sessions require a task id")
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
	if in.CredentialID != nil {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM task_credentials WHERE id = $1 AND task_id = $2`,
			*in.CredentialID, s.taskID).Scan(&n); err != nil {
			return nil, fmt.Errorf("credential_id %d does not belong to task %d", *in.CredentialID, s.taskID)
		}
	}
	if in.LootID != nil {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM task_loot WHERE id = $1 AND task_id = $2`,
			*in.LootID, s.taskID).Scan(&n); err != nil {
			return nil, fmt.Errorf("loot_id %d does not belong to task %d", *in.LootID, s.taskID)
		}
	}
	var out TaskSession
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO task_sessions (task_id, proto, host, port, identity, credential_id, loot_id,
		                           shell_session_id, privilege, status, evidence_node_id, notes)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT (task_id, proto, host, port, identity) DO UPDATE
		SET credential_id    = COALESCE(EXCLUDED.credential_id, task_sessions.credential_id),
		    loot_id          = COALESCE(EXCLUDED.loot_id, task_sessions.loot_id),
		    shell_session_id = CASE WHEN EXCLUDED.shell_session_id = '' THEN task_sessions.shell_session_id ELSE EXCLUDED.shell_session_id END,
		    privilege        = CASE WHEN EXCLUDED.privilege = '' THEN task_sessions.privilege ELSE EXCLUDED.privilege END,
		    status           = EXCLUDED.status,
		    evidence_node_id = COALESCE(EXCLUDED.evidence_node_id, task_sessions.evidence_node_id),
		    notes            = CASE WHEN EXCLUDED.notes = '' THEN task_sessions.notes ELSE EXCLUDED.notes END,
		    updated_at       = now()
		RETURNING id, task_id, proto, host, port, identity, credential_id, loot_id,
		          shell_session_id, privilege, status, notes, created_at, updated_at`,
		s.taskID, in.Proto, in.Host, in.Port, in.Identity, in.CredentialID, in.LootID,
		in.ShellSessionID, in.Privilege, in.Status, in.EvidenceNodeID, in.Notes).
		Scan(&out.ID, &out.TaskID, &out.Proto, &out.Host, &out.Port, &out.Identity,
			&out.CredentialID, &out.LootID, &out.ShellSessionID, &out.Privilege,
			&out.Status, &out.Notes, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		return nil, err
	}
	out.HasShell = strings.TrimSpace(out.ShellSessionID) != ""
	return &out, nil
}

// List returns the task's sessions, open first then newest.
//
// Deprecated for prompting paths: use ListLimit so one task cannot dump every
// session it ever held into a prompt.
func (s *SessionStore) List(ctx context.Context, status string) ([]TaskSession, error) {
	return s.ListLimit(ctx, status, 0)
}

const sessionListMaxLimit = 1000

// ListLimit returns one page of sessions, open first then newest. limit <= 0
// means no LIMIT clause.
func (s *SessionStore) ListLimit(ctx context.Context, status string, limit int) ([]TaskSession, error) {
	if s == nil || !s.db.ready() {
		return nil, errors.New("session store is not connected")
	}
	if s.taskID <= 0 {
		return nil, errors.New("sessions require a task id")
	}
	status = strings.ToLower(strings.TrimSpace(status))
	q := `SELECT id, task_id, proto, host, port, identity, credential_id, loot_id,
	          shell_session_id, privilege, status, notes, created_at, updated_at
		FROM task_sessions WHERE task_id = $1`
	args := []any{s.taskID}
	if status != "" && status != "all" {
		if !taskSessionStatuses[status] {
			return nil, errors.New("status must be open, closed, lost or all")
		}
		args = append(args, status)
		q += fmt.Sprintf(" AND status = $%d", len(args))
	}
	q += " ORDER BY (status = 'open') DESC, id DESC"
	if limit > 0 {
		if limit > sessionListMaxLimit {
			limit = sessionListMaxLimit
		}
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskSession{}
	for rows.Next() {
		var it TaskSession
		var credID, lootID sql.NullInt64
		if err := rows.Scan(&it.ID, &it.TaskID, &it.Proto, &it.Host, &it.Port, &it.Identity,
			&credID, &lootID, &it.ShellSessionID, &it.Privilege, &it.Status, &it.Notes,
			&it.CreatedAt, &it.UpdatedAt); err != nil {
			return nil, err
		}
		if credID.Valid {
			it.CredentialID = &credID.Int64
		}
		if lootID.Valid {
			it.LootID = &lootID.Int64
		}
		it.HasShell = strings.TrimSpace(it.ShellSessionID) != ""
		out = append(out, it)
	}
	return out, rows.Err()
}

// Count reports how many sessions match the status filter, for truncation notes.
func (s *SessionStore) Count(ctx context.Context, status string) (int, error) {
	if s == nil || !s.db.ready() {
		return 0, errors.New("session store is not connected")
	}
	if s.taskID <= 0 {
		return 0, errors.New("sessions require a task id")
	}
	status = strings.ToLower(strings.TrimSpace(status))
	q := `SELECT count(*) FROM task_sessions WHERE task_id = $1`
	args := []any{s.taskID}
	if status != "" && status != "all" {
		if !taskSessionStatuses[status] {
			return 0, errors.New("status must be open, closed, lost or all")
		}
		args = append(args, status)
		q += fmt.Sprintf(" AND status = $%d", len(args))
	}
	var n int
	err := s.db.QueryRowContext(ctx, q, args...).Scan(&n)
	return n, err
}

// Get reads one session, scoped to this task. HasShell is computed from the
// stored handle, the same way the list path computes it.
func (s *SessionStore) Get(ctx context.Context, id int64) (*TaskSession, error) {
	if s.taskID <= 0 {
		return nil, errors.New("sessions require a task id")
	}
	var it TaskSession
	var credID, lootID sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
		SELECT id, task_id, proto, host, port, identity, credential_id, loot_id,
		       shell_session_id, privilege, status, notes, created_at, updated_at
		FROM task_sessions WHERE id = $1 AND task_id = $2`, id, s.taskID).
		Scan(&it.ID, &it.TaskID, &it.Proto, &it.Host, &it.Port, &it.Identity,
			&credID, &lootID, &it.ShellSessionID, &it.Privilege, &it.Status, &it.Notes,
			&it.CreatedAt, &it.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, errors.New("session not found")
	}
	if err != nil {
		return nil, err
	}
	if credID.Valid {
		it.CredentialID = &credID.Int64
	}
	if lootID.Valid {
		it.LootID = &lootID.Int64
	}
	it.HasShell = strings.TrimSpace(it.ShellSessionID) != ""
	return &it, nil
}

// SetStatus moves one session's lifecycle, scoped to this task.
func (s *SessionStore) SetStatus(ctx context.Context, id int64, status, notes string) error {
	status = strings.ToLower(strings.TrimSpace(status))
	if !taskSessionStatuses[status] {
		return errors.New("status must be open, closed or lost")
	}
	tag, err := s.db.ExecContext(ctx, `
		UPDATE task_sessions
		SET status = $1, notes = CASE WHEN $2 = '' THEN notes ELSE $2 END, updated_at = now()
		WHERE id = $3 AND task_id = $4`, status, strings.TrimSpace(notes), id, s.taskID)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return errors.New("session not found")
	}
	return nil
}

// AttachShell binds a tmux session handle to a recorded foothold, so the next
// worker turn can reuse it with shell_send instead of authenticating again.
func (s *SessionStore) AttachShell(ctx context.Context, id int64, shellSessionID string) error {
	shellSessionID = strings.TrimSpace(shellSessionID)
	if shellSessionID == "" {
		return errors.New("shell_session_id is required")
	}
	tag, err := s.db.ExecContext(ctx, `
		UPDATE task_sessions SET shell_session_id = $1, updated_at = now()
		WHERE id = $2 AND task_id = $3`, shellSessionID, id, s.taskID)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return errors.New("session not found")
	}
	return nil
}
