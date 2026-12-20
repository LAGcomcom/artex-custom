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

// Protocol evidence is the non-HTTP sibling of traffic evidence.
//
// traffic_evidence_snapshots is HTTP by construction: url, method, status,
// request head, response head. An SMB session, an LDAP bind, a Kerberos exchange,
// a MySQL login or a WinRM shell produces no HTTP exchange, so before this table a
// finding resting on one could cite only a fact -- and a fact is a claim, not a
// capture. This stores the tool, the exact command and the transcript, so the
// report can point at the exchange that proves the claim.
//
// The transcript can carry a bind password or a session key, so it is sealed at
// rest with the same secret box as task_credentials.password (db/secrets.go).
// transcript_hash is the SHA-256 of the plaintext: a sealed value has a random
// nonce and cannot be a uniqueness key, so the hash is what makes a re-captured
// exchange an update rather than a second row.
type ProtocolEvidence struct {
	ID             int64     `json:"id"`
	TaskID         int64     `json:"task_id"`
	Proto          string    `json:"proto"`
	Host           string    `json:"host,omitempty"`
	Port           int       `json:"port,omitempty"`
	Tool           string    `json:"tool,omitempty"`
	Command        string    `json:"command,omitempty"`
	Transcript     string    `json:"transcript"`
	ExitCode       *int      `json:"exit_code,omitempty"`
	CapturedAt     time.Time `json:"captured_at"`
	EvidenceNodeID *int64    `json:"evidence_node_id,omitempty"`
	Notes          string    `json:"notes,omitempty"`
}

// ProtocolEvidenceInput is one record accepted by evidence_record.
type ProtocolEvidenceInput struct {
	Proto          string `json:"proto"`
	Host           string `json:"host,omitempty"`
	Port           int    `json:"port,omitempty"`
	Tool           string `json:"tool,omitempty"`
	Command        string `json:"command"`
	Transcript     string `json:"transcript"`
	ExitCode       *int   `json:"exit_code,omitempty"`
	EvidenceNodeID *int64 `json:"evidence_node_id,omitempty"`
	Notes          string `json:"notes,omitempty"`
}

// ProtocolEvidenceKinds mirrors the CHECK on task_protocol_evidence.proto.
func ProtocolEvidenceKinds() []string {
	return []string{
		"tcp", "udp", "smb", "ldap", "kerberos", "dns", "ssh", "rdp", "winrm",
		"mssql", "mysql", "postgres", "redis", "ftp", "smtp", "snmp", "other",
	}
}

var protocolEvidenceKinds = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range ProtocolEvidenceKinds() {
		m[k] = true
	}
	return m
}()

// EvidenceStore operates on one task's protocol captures.
type EvidenceStore struct {
	db     *DB
	taskID int64
}

func (d *DB) ProtocolEvidence(taskID int64) *EvidenceStore {
	return &EvidenceStore{db: d, taskID: taskID}
}

func (s *ExplorationStore) ProtocolEvidence(taskID int64) *EvidenceStore {
	return s.db.ProtocolEvidence(taskID)
}

func (s *EvidenceStore) TaskID() int64 { return s.taskID }

func (in ProtocolEvidenceInput) normalize() (ProtocolEvidenceInput, error) {
	in.Proto = strings.ToLower(strings.TrimSpace(in.Proto))
	in.Host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(in.Host, ".")))
	in.Tool = strings.TrimSpace(in.Tool)
	in.Command = strings.TrimSpace(in.Command)
	in.Notes = strings.TrimSpace(in.Notes)
	if !protocolEvidenceKinds[in.Proto] {
		return in, fmt.Errorf("proto must be one of %s", strings.Join(ProtocolEvidenceKinds(), ", "))
	}
	if strings.TrimSpace(in.Command) == "" {
		return in, errors.New("command is required: the exact invocation that produced this transcript")
	}
	if strings.TrimSpace(in.Transcript) == "" {
		return in, errors.New("transcript is required: the captured output, not a summary of it")
	}
	if in.Port < 0 || in.Port > 65535 {
		return in, errors.New("port must be between 1 and 65535")
	}
	return in, nil
}

func evidenceTranscriptHash(proto, host, command, transcript string) string {
	sum := sha256.Sum256([]byte(proto + "\x00" + host + "\x00" + command + "\x00" + transcript))
	return hex.EncodeToString(sum[:])
}

// Record stores one capture. Re-capturing the identical exchange (same proto,
// host, command and transcript) returns the existing row instead of adding a
// duplicate, so a retried command does not inflate the evidence list.
func (s *EvidenceStore) Record(ctx context.Context, in ProtocolEvidenceInput) (*ProtocolEvidence, error) {
	if s.taskID <= 0 {
		return nil, errors.New("protocol evidence requires a task id")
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
	sealed, err := sealSecret(colProtocolTranscript, in.Transcript)
	if err != nil {
		return nil, err
	}
	hash := evidenceTranscriptHash(in.Proto, in.Host, in.Command, in.Transcript)
	var out ProtocolEvidence
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO task_protocol_evidence (task_id, proto, host, port, tool, command, transcript,
		                                    transcript_hash, exit_code, evidence_node_id, notes)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT DO NOTHING
		RETURNING id, task_id, proto, host, port, tool, command, transcript,
		          exit_code, captured_at, evidence_node_id, notes`,
		s.taskID, in.Proto, in.Host, in.Port, in.Tool, in.Command, sealed,
		hash, in.ExitCode, in.EvidenceNodeID, in.Notes).
		Scan(&out.ID, &out.TaskID, &out.Proto, &out.Host, &out.Port, &out.Tool, &out.Command,
			&out.Transcript, &out.ExitCode, &out.CapturedAt, &out.EvidenceNodeID, &out.Notes)
	if err == sql.ErrNoRows {
		// The identical capture already exists; return it rather than an error.
		return s.getByHash(ctx, hash)
	}
	if err != nil {
		return nil, err
	}
	out.Transcript = in.Transcript
	return &out, nil
}

func (s *EvidenceStore) getByHash(ctx context.Context, hash string) (*ProtocolEvidence, error) {
	var out ProtocolEvidence
	var transcript string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, task_id, proto, host, port, tool, command, transcript, exit_code,
		       captured_at, evidence_node_id, notes
		FROM task_protocol_evidence WHERE task_id = $1 AND transcript_hash = $2`,
		s.taskID, hash).
		Scan(&out.ID, &out.TaskID, &out.Proto, &out.Host, &out.Port, &out.Tool, &out.Command,
			&transcript, &out.ExitCode, &out.CapturedAt, &out.EvidenceNodeID, &out.Notes)
	if err != nil {
		return nil, err
	}
	if out.Transcript, err = openSecret(colProtocolTranscript, transcript); err != nil {
		return nil, err
	}
	return &out, nil
}

// List returns the task's captures, newest first, optionally filtered by proto.
// withTranscript=false omits the transcript body, which is what the overview and
// the report use: they need to know a capture exists and what it proves.
func (s *EvidenceStore) List(ctx context.Context, proto string, withTranscript bool) ([]ProtocolEvidence, error) {
	return s.ListLimit(ctx, proto, withTranscript, 0)
}

// evidenceListMaxLimit caps one page.
const evidenceListMaxLimit = 1000

// ListLimit is List with a page cap. limit <= 0 means no LIMIT clause.
func (s *EvidenceStore) ListLimit(ctx context.Context, proto string, withTranscript bool, limit int) ([]ProtocolEvidence, error) {
	if s == nil || !s.db.ready() {
		return nil, errors.New("protocol evidence store is not connected")
	}
	if s.taskID <= 0 {
		return nil, errors.New("protocol evidence requires a task id")
	}
	proto = strings.ToLower(strings.TrimSpace(proto))
	q := `SELECT id, task_id, proto, host, port, tool, command, transcript, exit_code,
	          captured_at, evidence_node_id, notes
		FROM task_protocol_evidence WHERE task_id = $1`
	args := []any{s.taskID}
	if proto != "" && proto != "all" {
		if !protocolEvidenceKinds[proto] {
			// A filter that names no proto selects nothing. Returning an error made
			// the console's own dropdown a 500 whenever it drifted behind the enum;
			// the write path still validates (Record rejects an unknown proto).
			return []ProtocolEvidence{}, nil
		}
		args = append(args, proto)
		q += fmt.Sprintf(" AND proto = $%d", len(args))
	}
	q += " ORDER BY id DESC"
	if limit > 0 {
		if limit > evidenceListMaxLimit {
			limit = evidenceListMaxLimit
		}
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProtocolEvidence{}
	for rows.Next() {
		var it ProtocolEvidence
		var transcript string
		if err := rows.Scan(&it.ID, &it.TaskID, &it.Proto, &it.Host, &it.Port, &it.Tool, &it.Command,
			&transcript, &it.ExitCode, &it.CapturedAt, &it.EvidenceNodeID, &it.Notes); err != nil {
			return nil, err
		}
		if withTranscript {
			if it.Transcript, err = openSecret(colProtocolTranscript, transcript); err != nil {
				return nil, err
			}
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// CountByProto reports how many captures the task holds per protocol. The
// overview used to List every row just to count them, which read (and could
// decrypt) the whole evidence table on every planner prompt.
func (s *EvidenceStore) CountByProto(ctx context.Context) (map[string]int, error) {
	if s == nil || !s.db.ready() {
		return nil, errors.New("protocol evidence store is not connected")
	}
	if s.taskID <= 0 {
		return nil, errors.New("protocol evidence requires a task id")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT proto, count(*) FROM task_protocol_evidence WHERE task_id = $1 GROUP BY proto`, s.taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var proto string
		var n int
		if err := rows.Scan(&proto, &n); err != nil {
			return nil, err
		}
		out[proto] = n
	}
	return out, rows.Err()
}

// Bind attaches a capture to a finding, mirroring finding_traffic_bindings: role
// says what the capture proves (proof, supporting, counterevidence), position
// orders the report. Re-binding the same pair updates the role and note.
func (s *EvidenceStore) Bind(ctx context.Context, findingID, evidenceID int64, role, note string) error {
	if findingID <= 0 || evidenceID <= 0 {
		return errors.New("finding_id and evidence_id are required")
	}
	role = strings.ToLower(strings.TrimSpace(role))
	if role == "" {
		role = "supporting"
	}
	switch role {
	case "proof", "supporting", "counterevidence":
	default:
		return errors.New("role must be proof, supporting or counterevidence")
	}
	// Both rows must belong to this task: a capture from another engagement, or a
	// finding of another task, would make the report cite something it never did.
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM task_protocol_evidence WHERE id = $1 AND task_id = $2`,
		evidenceID, s.taskID).Scan(&n); err != nil {
		return fmt.Errorf("evidence_id %d does not belong to task %d", evidenceID, s.taskID)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM findings WHERE id = $1 AND task_id = $2`,
		findingID, s.taskID).Scan(&n); err != nil {
		return fmt.Errorf("finding_id %d does not belong to task %d", findingID, s.taskID)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO finding_protocol_bindings (finding_id, evidence_id, role, note, position)
		VALUES ($1,$2,$3,$4, COALESCE((SELECT max(position)+1 FROM finding_protocol_bindings WHERE finding_id = $1), 0))
		ON CONFLICT (finding_id, evidence_id) DO UPDATE
		SET role = EXCLUDED.role,
		    note = CASE WHEN EXCLUDED.note = '' THEN finding_protocol_bindings.note ELSE EXCLUDED.note END`,
		findingID, evidenceID, role, strings.TrimSpace(note))
	return err
}

// BoundForFinding returns the captures bound to one finding, in report order.
func (s *EvidenceStore) BoundForFinding(ctx context.Context, findingID int64) ([]ProtocolEvidence, error) {
	if findingID <= 0 {
		return nil, errors.New("finding_id is required")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT e.id, e.task_id, e.proto, e.host, e.port, e.tool, e.command, e.transcript,
		       e.exit_code, e.captured_at, e.evidence_node_id, e.notes
		FROM finding_protocol_bindings b
		JOIN task_protocol_evidence e ON e.id = b.evidence_id
		WHERE b.finding_id = $1 AND e.task_id = $2
		ORDER BY b.position, b.id`, findingID, s.taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProtocolEvidence{}
	for rows.Next() {
		var it ProtocolEvidence
		var transcript string
		if err := rows.Scan(&it.ID, &it.TaskID, &it.Proto, &it.Host, &it.Port, &it.Tool, &it.Command,
			&transcript, &it.ExitCode, &it.CapturedAt, &it.EvidenceNodeID, &it.Notes); err != nil {
			return nil, err
		}
		if it.Transcript, err = openSecret(colProtocolTranscript, transcript); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}
