package db

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// Chain variables are the small set of values a chain_run needs between calls:
// the id it was given, the directory a probe answered with, the name of the
// shell it uploaded. They are scoped to (task, chain, target), so the same
// payload against two hosts never shares a path, and they never hold a password
// (task_credentials owns credentials, sealed at rest).

const (
	// ChainVarMaxValueRunes bounds one stored value. A longer payload belongs on
	// the payload shelf, not in a variable echoed into every transcript.
	ChainVarMaxValueRunes = 4096
	// ChainVarSourceAgent marks a value the agent supplied or a probe extracted.
	ChainVarSourceAgent = "agent"
	// ChainVarSourceUser marks a value the operator typed in the panel.
	ChainVarSourceUser = "user"
)

var ErrChainVarsInvalid = errors.New("chain vars need a task, chain id and target")

// ChainVar is one remembered value and where it came from.
type ChainVar struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Source string `json:"source"`
}

func normalizeChainVarSource(source string) string {
	if strings.EqualFold(strings.TrimSpace(source), ChainVarSourceUser) {
		return ChainVarSourceUser
	}
	return ChainVarSourceAgent
}

// NormalizeChainVarName accepts only names that can actually be applied: the
// probe layer replaces {{NAME}} literally, so a brace, space or slash in the
// name would be stored and then never match.
func NormalizeChainVarName(name string) string {
	name = strings.TrimSpace(name)
	name = strings.TrimPrefix(name, "{{")
	name = strings.TrimSuffix(name, "}}")
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	for _, r := range name {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '_' || r == '.' || r == '-':
		default:
			return ""
		}
	}
	return name
}

func capChainVarValue(value string) string {
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) > ChainVarMaxValueRunes {
		value = string([]rune(value)[:ChainVarMaxValueRunes])
	}
	return value
}

// SaveChainVars upserts every usable value in one statement. Empty names and
// empty values are skipped rather than stored: a blank value would mask a later
// good one and never fill a placeholder anyway.
func (d *DB) SaveChainVars(ctx context.Context, taskID int64, chainID, target string, vars map[string]string, source string) error {
	if taskID <= 0 {
		return ErrChainVarsInvalid
	}
	chainID = strings.TrimSpace(chainID)
	target = strings.TrimSpace(target)
	if chainID == "" || target == "" {
		return ErrChainVarsInvalid
	}
	source = normalizeChainVarSource(source)
	rows := make([]ChainVar, 0, len(vars))
	for name, value := range vars {
		name = NormalizeChainVarName(name)
		value = capChainVarValue(value)
		if name == "" || value == "" {
			continue
		}
		rows = append(rows, ChainVar{Name: name, Value: value, Source: source})
	}
	if len(rows) == 0 {
		return nil
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })

	var b strings.Builder
	b.WriteString("INSERT INTO task_chain_vars (task_id, chain_id, target, name, value, source) VALUES ")
	args := make([]any, 0, len(rows)*6)
	for i, r := range rows {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "($%d,$%d,$%d,$%d,$%d,$%d)", i*6+1, i*6+2, i*6+3, i*6+4, i*6+5, i*6+6)
		args = append(args, taskID, chainID, target, r.Name, r.Value, r.Source)
	}
	b.WriteString(" ON CONFLICT (task_id, chain_id, target, name) DO UPDATE" +
		" SET value = EXCLUDED.value, source = EXCLUDED.source, updated_at = now()")
	if _, err := d.ExecContext(ctx, b.String(), args...); err != nil {
		return fmt.Errorf("save chain vars: %w", err)
	}
	return nil
}

// ChainVars returns the remembered values and their sources. A chain that was
// never run is not an error: both maps come back empty.
func (d *DB) ChainVars(ctx context.Context, taskID int64, chainID, target string) (map[string]string, map[string]string, error) {
	values := map[string]string{}
	sources := map[string]string{}
	if taskID <= 0 {
		return values, sources, ErrChainVarsInvalid
	}
	rows, err := d.QueryContext(ctx,
		"SELECT name, value, source FROM task_chain_vars WHERE task_id = $1 AND chain_id = $2 AND target = $3 ORDER BY name",
		taskID, strings.TrimSpace(chainID), strings.TrimSpace(target))
	if err != nil {
		return nil, nil, fmt.Errorf("load chain vars: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name, value, source string
		if err := rows.Scan(&name, &value, &source); err != nil {
			return nil, nil, fmt.Errorf("scan chain var: %w", err)
		}
		values[name] = value
		sources[name] = source
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("chain vars rows: %w", err)
	}
	return values, sources, nil
}

// ChainVars reads what chain_run remembered for one chain against one target.
func (s *ExplorationStore) ChainVars(ctx context.Context, taskID int64, chainID, target string) (map[string]string, map[string]string, error) {
	return s.db.ChainVars(ctx, taskID, chainID, target)
}

// SaveChainVars remembers values the agent supplied or a probe extracted.
func (s *ExplorationStore) SaveChainVars(ctx context.Context, taskID int64, chainID, target string, vars map[string]string) error {
	return s.db.SaveChainVars(ctx, taskID, chainID, target, vars, ChainVarSourceAgent)
}

// TaskCredentialsFor reads the task's accounts (decrypted) for a chain that
// needs a login; the agent tool surface exposes the same rows as
// list_task_credentials.
func (s *ExplorationStore) TaskCredentialsFor(ctx context.Context, taskID int64) ([]TaskCredential, error) {
	return s.db.TaskCredentialsContext(ctx, taskID)
}
