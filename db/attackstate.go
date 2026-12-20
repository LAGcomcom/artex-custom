package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// AttackEntity is one node of a task's attack state (the third graph): a host,
// service, identity, credential, session, privilege, pivot or cloud role that
// the engagement currently owns. The asset graph describes what exists in the
// world; this graph describes what we hold. It is task-scoped: one task's
// foothold never leaks into another task's state.
type AttackEntity struct {
	ID             int64          `json:"id"`
	TaskID         int64          `json:"task_id"`
	Kind           string         `json:"kind"`
	Key            string         `json:"key"`
	Label          string         `json:"label,omitempty"`
	AssetID        *int64         `json:"asset_id,omitempty"`
	CredentialID   *int64         `json:"credential_id,omitempty"`
	LootID         *int64         `json:"loot_id,omitempty"`
	Props          map[string]any `json:"props,omitempty"`
	Confidence     string         `json:"confidence"`
	EvidenceNodeID *int64         `json:"evidence_node_id,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// AttackEdge is one relationship between two attack entities. src/dst are
// entity keys in tool input and ids in the stored graph; the JSON form keeps the
// keys because they are what a model can reason about.
type AttackEdge struct {
	ID             int64          `json:"id"`
	TaskID         int64          `json:"task_id"`
	SrcID          int64          `json:"src_id"`
	DstID          int64          `json:"dst_id"`
	Src            string         `json:"src"`
	Rel            string         `json:"rel"`
	Dst            string         `json:"dst"`
	Props          map[string]any `json:"props,omitempty"`
	Confidence     string         `json:"confidence"`
	EvidenceNodeID *int64         `json:"evidence_node_id,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
}

// AttackOverview is the whole task-scoped attack state in one read. It is small
// by nature (a task's footholds, not the global asset inventory), so the tools
// can return it whole and the planner/task_brief can compact it.
type AttackOverview struct {
	TaskID   int64          `json:"task_id"`
	Entities []AttackEntity `json:"entities"`
	Edges    []AttackEdge   `json:"edges"`
	Counts   map[string]int `json:"counts"`
}

// AttackEntityInput is one upsert element accepted by state_update.
type AttackEntityInput struct {
	Kind           string         `json:"kind"`
	Key            string         `json:"key"`
	Label          string         `json:"label,omitempty"`
	AssetID        *int64         `json:"asset_id,omitempty"`
	CredentialID   *int64         `json:"credential_id,omitempty"`
	LootID         *int64         `json:"loot_id,omitempty"`
	Props          map[string]any `json:"props,omitempty"`
	Confidence     string         `json:"confidence,omitempty"`
	EvidenceNodeID *int64         `json:"evidence_node_id,omitempty"`
}

// AttackEdgeInput is one upsert element accepted by state_update. Src and Dst
// are entity keys, not database ids: the writer should not need to know row ids.
type AttackEdgeInput struct {
	Src            string         `json:"src"`
	Rel            string         `json:"rel"`
	Dst            string         `json:"dst"`
	Props          map[string]any `json:"props,omitempty"`
	Confidence     string         `json:"confidence,omitempty"`
	EvidenceNodeID *int64         `json:"evidence_node_id,omitempty"`
}

const (
	AttackKindHost       = "host"
	AttackKindService    = "service"
	AttackKindIdentity   = "identity"
	AttackKindCredential = "credential"
	AttackKindSession    = "session"
	AttackKindPrivilege  = "privilege"
	AttackKindPivot      = "pivot"
	AttackKindCloudRole  = "cloud_role"
	// AttackKindLoot is collected material that is not a login account (a hash,
	// a ticket, a key, a cookie). It is held material like a credential, so the
	// planner must see it in "what do we own"; the value itself stays sealed in
	// task_loot and only loot_id is referenced here.
	AttackKindLoot = "loot"
)

// AttackKindList is the accepted entity kinds, in display order. Tools and the
// state view enumerate this instead of repeating the literal list.
func AttackKindList() []string {
	return []string{
		AttackKindHost, AttackKindService, AttackKindIdentity, AttackKindCredential,
		AttackKindSession, AttackKindPrivilege, AttackKindPivot, AttackKindCloudRole,
		AttackKindLoot,
	}
}

var attackEntityKinds = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range AttackKindList() {
		m[k] = true
	}
	return m
}()

var attackEdgeRels = map[string]bool{
	"runs_on": true, "has_service": true, "authenticates_as": true, "has_session": true,
	"holds_privilege": true, "pivots_to": true, "member_of": true, "trusts": true,
	"reachable_from": true, "exploits": true,
}

// attackSecretProps are property keys a caller must never put into an entity.
// Credentials live in task_credentials; an attack entity carries only metadata.
var attackSecretProps = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "secret": true, "token": true,
	"apikey": true, "accesskey": true, "privatekey": true, "clientsecret": true,
	"authorization": true, "cookie": true, "setcookie": true, "sessionkey": true,
	"sessionid": true, "bearer": true,
}

// AttackStore operates on the task's attack state graph.
type AttackStore struct {
	db     *DB
	taskID int64
}

// AttackState returns the attack-state store bound to one task.
func (d *DB) AttackState(taskID int64) *AttackStore { return &AttackStore{db: d, taskID: taskID} }

// AttackState mirrors the credential tools' thin-wrapper pattern: ToolSet
// already holds the task's exploration store, so no extra server wiring is needed.
func (s *ExplorationStore) AttackState(taskID int64) *AttackStore { return s.db.AttackState(taskID) }

func (s *AttackStore) TaskID() int64 { return s.taskID }

// NormalizeAttackKey canonicalizes an entity key and rejects malformed ones.
// Prefixes are mandatory so a writer cannot accidentally create a host named
// "cred:7" or a credential named "10.0.0.5". Host names are lowercased; the rest
// preserves the caller's spelling (usernames and labels can be case-sensitive).
func NormalizeAttackKey(kind, key string) (string, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	key = strings.TrimSpace(key)
	if key == "" {
		return "", fmt.Errorf("entity key is required")
	}
	prefix := ""
	switch kind {
	case AttackKindHost:
		prefix = "host:"
	case AttackKindService:
		prefix = "svc:"
	case AttackKindIdentity:
		prefix = "id:"
	case AttackKindCredential:
		prefix = "cred:"
	case AttackKindSession:
		prefix = "sess:"
	case AttackKindPrivilege:
		prefix = "priv:"
	case AttackKindPivot:
		prefix = "pivot:"
	case AttackKindCloudRole:
		prefix = "role:"
	case AttackKindLoot:
		prefix = "loot:"
	default:
		return "", fmt.Errorf("unknown attack entity kind %q", kind)
	}
	if !strings.HasPrefix(strings.ToLower(key), prefix) {
		return "", fmt.Errorf("%s entity key must start with %q (got %q)", kind, prefix, key)
	}
	rest := strings.TrimSpace(key[len(prefix):])
	if rest == "" {
		return "", fmt.Errorf("%s entity key has an empty payload", kind)
	}
	if kind == AttackKindCredential {
		id, err := strconv.ParseInt(rest, 10, 64)
		if err != nil || id <= 0 {
			return "", fmt.Errorf("credential entity key must be cred:<task_credentials.id> (got %q)", key)
		}
	}
	if kind == AttackKindLoot {
		id, err := strconv.ParseInt(rest, 10, 64)
		if err != nil || id <= 0 {
			return "", fmt.Errorf("loot entity key must be loot:<task_loot.id> (got %q)", key)
		}
	}
	if kind == AttackKindHost {
		rest = strings.ToLower(rest)
	}
	return prefix + rest, nil
}

func normalizeAttackConfidence(v string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "observed":
		return "observed", true
	case "inferred":
		return "inferred", false
	default:
		return "", false
	}
}

func attackPropsContainSecret(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, vv := range x {
			n := strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(k))
			if attackSecretProps[n] {
				return true
			}
			if attackPropsContainSecret(vv) {
				return true
			}
		}
	case []any:
		for _, vv := range x {
			if attackPropsContainSecret(vv) {
				return true
			}
		}
	}
	return false
}

func marshalAttackProps(props map[string]any) (string, error) {
	if props == nil {
		return "{}", nil
	}
	if attackPropsContainSecret(props) {
		return "", errors.New("attack entity props must not contain secrets (password/token/cookie/authorization); store the credential in task_credentials and reference its id instead")
	}
	b, err := json.Marshal(props)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func unmarshalAttackProps(raw []byte) map[string]any {
	if len(raw) == 0 {
		return map[string]any{}
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return map[string]any{}
	}
	return m
}

// checkAttackEvidence verifies that a fact node belongs to this task's
// exploration. Evidence from a linked task is read-only and cannot establish
// this task's state.
func (s *AttackStore) checkAttackEvidence(ctx context.Context, id int64) error {
	if id <= 0 {
		return nil
	}
	var n int
	err := s.db.QueryRowContext(ctx, `
		SELECT 1 FROM exploration_nodes n
		JOIN tasks t ON t.exploration_id = n.exploration_id
		WHERE n.id = $1 AND n.kind = 'fact' AND t.id = $2`, id, s.taskID).Scan(&n)
	if err == sql.ErrNoRows {
		return fmt.Errorf("evidence_node_id %d is not a fact node of task %d", id, s.taskID)
	}
	return err
}

func (s *AttackStore) checkAttackCredential(ctx context.Context, id int64) error {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM task_credentials WHERE id = $1 AND task_id = $2`, id, s.taskID).Scan(&n)
	if err == sql.ErrNoRows {
		return fmt.Errorf("credential_id %d does not belong to task %d", id, s.taskID)
	}
	return err
}

func (s *AttackStore) checkAttackLoot(ctx context.Context, id int64) error {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM task_loot WHERE id = $1 AND task_id = $2`, id, s.taskID).Scan(&n)
	if err == sql.ErrNoRows {
		return fmt.Errorf("loot_id %d does not belong to task %d", id, s.taskID)
	}
	return err
}

func (s *AttackStore) checkAttackAsset(ctx context.Context, id int64) error {
	ids, err := s.db.Assets().GetByIDsInScope(s.taskID, []int64{id})
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return fmt.Errorf("asset_id %d is outside task %d's scope", id, s.taskID)
	}
	return nil
}

// Upsert writes entities and edges in one transaction. Observed entities without
// a fact evidence node are downgraded to inferred: "I saw it" needs a receipt,
// the same rule the exploration graph applies to facts.
func (s *AttackStore) Upsert(ctx context.Context, entities []AttackEntityInput, edges []AttackEdgeInput) (entityCount, edgeCount int, err error) {
	if s.taskID <= 0 {
		return 0, 0, errors.New("attack state requires a task id")
	}
	normEntities := make([]AttackEntityInput, 0, len(entities))
	for i, in := range entities {
		kind := strings.ToLower(strings.TrimSpace(in.Kind))
		if !attackEntityKinds[kind] {
			return 0, 0, fmt.Errorf("entities[%d]: unknown kind %q", i, in.Kind)
		}
		key, kerr := NormalizeAttackKey(kind, in.Key)
		if kerr != nil {
			return 0, 0, fmt.Errorf("entities[%d]: %w", i, kerr)
		}
		conf, ok := normalizeAttackConfidence(in.Confidence)
		if !ok {
			return 0, 0, fmt.Errorf("entities[%d]: confidence must be observed or inferred", i)
		}
		in.Kind, in.Key, in.Confidence = kind, key, conf
		if in.EvidenceNodeID != nil {
			if err := s.checkAttackEvidence(ctx, *in.EvidenceNodeID); err != nil {
				return 0, 0, fmt.Errorf("entities[%d]: %w", i, err)
			}
		} else {
			in.Confidence = "inferred"
		}
		if in.AssetID != nil {
			if err := s.checkAttackAsset(ctx, *in.AssetID); err != nil {
				return 0, 0, fmt.Errorf("entities[%d]: %w", i, err)
			}
		}
		if kind == AttackKindCredential && in.CredentialID == nil {
			return 0, 0, fmt.Errorf("entities[%d]: credential entities require credential_id", i)
		}
		if in.CredentialID != nil {
			if err := s.checkAttackCredential(ctx, *in.CredentialID); err != nil {
				return 0, 0, fmt.Errorf("entities[%d]: %w", i, err)
			}
			if kind == AttackKindCredential {
				want := "cred:" + strconv.FormatInt(*in.CredentialID, 10)
				if key != want {
					return 0, 0, fmt.Errorf("entities[%d]: credential key %q does not match credential_id %d (want %q)", i, key, *in.CredentialID, want)
				}
			}
		}
		if kind == AttackKindLoot && in.LootID == nil {
			return 0, 0, fmt.Errorf("entities[%d]: loot entities require loot_id", i)
		}
		if in.LootID != nil {
			if err := s.checkAttackLoot(ctx, *in.LootID); err != nil {
				return 0, 0, fmt.Errorf("entities[%d]: %w", i, err)
			}
			if kind == AttackKindLoot {
				want := "loot:" + strconv.FormatInt(*in.LootID, 10)
				if key != want {
					return 0, 0, fmt.Errorf("entities[%d]: loot key %q does not match loot_id %d (want %q)", i, key, *in.LootID, want)
				}
			}
		}
		normEntities = append(normEntities, in)
	}
	normEdges := make([]AttackEdgeInput, 0, len(edges))
	for i, in := range edges {
		rel := strings.ToLower(strings.TrimSpace(in.Rel))
		if !attackEdgeRels[rel] {
			return 0, 0, fmt.Errorf("edges[%d]: unknown rel %q", i, in.Rel)
		}
		src, serr := NormalizeAttackKey(kindForKey(in.Src), in.Src)
		if serr != nil {
			return 0, 0, fmt.Errorf("edges[%d] src: %w", i, serr)
		}
		dst, derr := NormalizeAttackKey(kindForKey(in.Dst), in.Dst)
		if derr != nil {
			return 0, 0, fmt.Errorf("edges[%d] dst: %w", i, derr)
		}
		conf, ok := normalizeAttackConfidence(in.Confidence)
		if !ok {
			return 0, 0, fmt.Errorf("edges[%d]: confidence must be observed or inferred", i)
		}
		if in.EvidenceNodeID != nil {
			if err := s.checkAttackEvidence(ctx, *in.EvidenceNodeID); err != nil {
				return 0, 0, fmt.Errorf("edges[%d]: %w", i, err)
			}
		} else {
			conf = "inferred"
		}
		in.Rel, in.Src, in.Dst, in.Confidence = rel, src, dst, conf
		normEdges = append(normEdges, in)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	keyToID := map[string]int64{}
	rows, err := tx.QueryContext(ctx, `SELECT entity_key, id FROM task_attack_entities WHERE task_id = $1`, s.taskID)
	if err != nil {
		return 0, 0, err
	}
	for rows.Next() {
		var k string
		var id int64
		if err := rows.Scan(&k, &id); err != nil {
			rows.Close()
			return 0, 0, err
		}
		keyToID[k] = id
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, err
	}
	rows.Close()

	for i, in := range normEntities {
		props, merr := marshalAttackProps(in.Props)
		if merr != nil {
			return 0, 0, fmt.Errorf("entities[%d]: %w", i, merr)
		}
		var id int64
		err := tx.QueryRowContext(ctx, `
			INSERT INTO task_attack_entities (task_id, kind, entity_key, label, asset_id, credential_id, loot_id, props, confidence, evidence_node_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (task_id, kind, entity_key) DO UPDATE
			SET label = CASE WHEN EXCLUDED.label = '' THEN task_attack_entities.label ELSE EXCLUDED.label END,
			    asset_id = COALESCE(EXCLUDED.asset_id, task_attack_entities.asset_id),
			    credential_id = COALESCE(EXCLUDED.credential_id, task_attack_entities.credential_id),
			    loot_id = COALESCE(EXCLUDED.loot_id, task_attack_entities.loot_id),
			    props = CASE WHEN EXCLUDED.props = '{}'::jsonb THEN task_attack_entities.props ELSE EXCLUDED.props END,
			    confidence = CASE WHEN EXCLUDED.confidence = 'observed' OR task_attack_entities.confidence = 'inferred' THEN EXCLUDED.confidence ELSE task_attack_entities.confidence END,
			    evidence_node_id = COALESCE(EXCLUDED.evidence_node_id, task_attack_entities.evidence_node_id),
			    updated_at = now()
			RETURNING id`,
			s.taskID, in.Kind, in.Key, strings.TrimSpace(in.Label), in.AssetID, in.CredentialID, in.LootID, props, in.Confidence, in.EvidenceNodeID).Scan(&id)
		if err != nil {
			return 0, 0, fmt.Errorf("entities[%d]: %w", i, err)
		}
		keyToID[in.Key] = id
	}

	for i, in := range normEdges {
		src, ok := keyToID[in.Src]
		if !ok {
			return 0, 0, fmt.Errorf("edges[%d]: src entity %q is not in this task's attack state; upsert it in the same call or first", i, in.Src)
		}
		dst, ok := keyToID[in.Dst]
		if !ok {
			return 0, 0, fmt.Errorf("edges[%d]: dst entity %q is not in this task's attack state; upsert it in the same call or first", i, in.Dst)
		}
		props, merr := marshalAttackProps(in.Props)
		if merr != nil {
			return 0, 0, fmt.Errorf("edges[%d]: %w", i, merr)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO task_attack_edges (task_id, src_id, dst_id, rel, props, confidence, evidence_node_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (task_id, src_id, rel, dst_id) DO UPDATE
			SET props = CASE WHEN EXCLUDED.props = '{}'::jsonb THEN task_attack_edges.props ELSE EXCLUDED.props END,
			    confidence = CASE WHEN EXCLUDED.confidence = 'observed' OR task_attack_edges.confidence = 'inferred' THEN EXCLUDED.confidence ELSE task_attack_edges.confidence END,
			    evidence_node_id = COALESCE(EXCLUDED.evidence_node_id, task_attack_edges.evidence_node_id),
			    updated_at = now()`,
			s.taskID, src, dst, in.Rel, props, in.Confidence, in.EvidenceNodeID); err != nil {
			return 0, 0, fmt.Errorf("edges[%d]: %w", i, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return len(normEntities), len(normEdges), nil
}

// kindForKey derives the entity kind from a key prefix. It is used only for
// edge endpoints, whose full entity is already known to the writer.
func kindForKey(key string) string {
	k := strings.ToLower(strings.TrimSpace(key))
	switch {
	case strings.HasPrefix(k, "host:"):
		return AttackKindHost
	case strings.HasPrefix(k, "svc:"):
		return AttackKindService
	case strings.HasPrefix(k, "id:"):
		return AttackKindIdentity
	case strings.HasPrefix(k, "cred:"):
		return AttackKindCredential
	case strings.HasPrefix(k, "sess:"):
		return AttackKindSession
	case strings.HasPrefix(k, "priv:"):
		return AttackKindPrivilege
	case strings.HasPrefix(k, "pivot:"):
		return AttackKindPivot
	case strings.HasPrefix(k, "role:"):
		return AttackKindCloudRole
	case strings.HasPrefix(k, "loot:"):
		return AttackKindLoot
	default:
		return ""
	}
}

// Overview reads the whole task-scoped attack state.
func (s *AttackStore) Overview(ctx context.Context) (*AttackOverview, error) {
	if s.taskID <= 0 {
		return nil, errors.New("attack state requires a task id")
	}
	out := &AttackOverview{TaskID: s.taskID, Entities: []AttackEntity{}, Edges: []AttackEdge{}, Counts: map[string]int{}}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, task_id, kind, entity_key, label, asset_id, credential_id, loot_id, props, confidence, evidence_node_id, created_at, updated_at
		FROM task_attack_entities WHERE task_id = $1 ORDER BY kind, id`, s.taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e AttackEntity
		var props []byte
		var assetID, credID, lootID, evidenceID sql.NullInt64
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Kind, &e.Key, &e.Label, &assetID, &credID, &lootID, &props, &e.Confidence, &evidenceID, &e.CreatedAt, &e.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		if assetID.Valid {
			e.AssetID = &assetID.Int64
		}
		if credID.Valid {
			e.CredentialID = &credID.Int64
		}
		if lootID.Valid {
			e.LootID = &lootID.Int64
		}
		if evidenceID.Valid {
			e.EvidenceNodeID = &evidenceID.Int64
		}
		e.Props = unmarshalAttackProps(props)
		out.Entities = append(out.Entities, e)
		out.Counts[e.Kind]++
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	erows, err := s.db.QueryContext(ctx, `
		SELECT e.id, e.task_id, e.src_id, e.dst_id, s.entity_key, e.rel, d.entity_key, e.props, e.confidence, e.evidence_node_id, e.created_at
		FROM task_attack_edges e
		JOIN task_attack_entities s ON s.id = e.src_id
		JOIN task_attack_entities d ON d.id = e.dst_id
		WHERE e.task_id = $1 ORDER BY e.id`, s.taskID)
	if err != nil {
		return nil, err
	}
	for erows.Next() {
		var e AttackEdge
		var props []byte
		var evidenceID sql.NullInt64
		if err := erows.Scan(&e.ID, &e.TaskID, &e.SrcID, &e.DstID, &e.Src, &e.Rel, &e.Dst, &props, &e.Confidence, &evidenceID, &e.CreatedAt); err != nil {
			erows.Close()
			return nil, err
		}
		if evidenceID.Valid {
			e.EvidenceNodeID = &evidenceID.Int64
		}
		e.Props = unmarshalAttackProps(props)
		out.Edges = append(out.Edges, e)
	}
	if err := erows.Err(); err != nil {
		erows.Close()
		return nil, err
	}
	erows.Close()
	return out, nil
}

// HasKey reports whether the task owns the exact entity key.
func (o *AttackOverview) HasKey(key string) bool {
	if o == nil {
		return false
	}
	for i := range o.Entities {
		if o.Entities[i].Key == key {
			return true
		}
	}
	return false
}

// ByKind returns the entities of one kind, preserving the query order.
func (o *AttackOverview) ByKind(kind string) []AttackEntity {
	if o == nil {
		return nil
	}
	var out []AttackEntity
	for _, e := range o.Entities {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}
