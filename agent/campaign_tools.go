package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Campaign layer tools, parts 3-6: loot, sessions, pivots, authorization matrix.
//
// The attack state graph (state_query / state_update) answers "what do we own"
// as keys. These tools give those keys something to act on: the material itself
// (loot), the live foothold (session, bound to a tmux PTY inside the worker),
// the way into the next network (pivot), and the identity x object matrix an
// access-control report needs. All four are task-scoped and store secrets
// sealed, so a worker that dies mid-chain does not take the foothold with it.

// campaignTaskID resolves the task id shared by the campaign-layer stores,
// mirroring attackStateStore: the ToolSet already holds the exploration store,
// so no extra server wiring is needed.
func (t *ToolSet) campaignTaskID() (int64, error) {
	if t.ts == nil {
		return 0, fmt.Errorf("the campaign layer is not enabled: task store is not initialized")
	}
	if t.taskID > 0 {
		return t.taskID, nil
	}
	id, err := t.ts.TaskID()
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("the campaign layer is only available inside a task")
	}
	t.taskID = id
	return id, nil
}

// --- loot ---

func (t *ToolSet) lootAdd() actool.CoreTool {
	return t.writeExpTool("loot_add",
		"Record material the engagement collected that is NOT a login account: an NTLM/NTLMv2 hash, a Kerberos ticket, an SSH private key, a certificate, a captured session cookie or bearer token, an API key, a cleartext password found in a config. Test accounts belong in save_task_credential; everything else that 'we hold this and can use it' belongs here. "+
			"The value is encrypted at rest and never echoed back in logs. The same (kind, host, domain, username, value) is one entry: re-collecting the same hash updates it instead of duplicating. Record what the material is usable for in usable_for ('pass-the-hash on 445', 'ldap bind as svc_backup') so a later round does not have to re-derive it. "+
			"Returns: {loot:{id, kind, host, domain, username, usable_for, source, value_set}} - the value itself is not echoed back, not even once: loot_get reads one entry by id when you actually need it.",
		obj(map[string]any{
			"kind":             map[string]any{"type": "string", "enum": db.TaskLootKinds(), "description": "what the material is"},
			"value":            str("the material itself: the hash, the ticket blob, the key, the cookie value, the token. Never a file path or a reference."),
			"host":             str("optional host the material was collected from / applies to"),
			"domain":           str("optional domain or realm (AD domain, tenant)"),
			"username":         str("optional account the material belongs to"),
			"usable_for":       str("optional: what this unlocks, e.g. 'pass-the-hash on 445', 'ldap bind as svc_backup'"),
			"note":             str("optional context: which tool/technique produced it"),
			"evidence_node_id": idp("optional fact node id proving the collection (record_fact returns it)"),
		}, "kind", "value"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				db.TaskLootInput
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			l, err := t.ts.Loot(taskID).Upsert(ctx, a.TaskLootInput)
			if err != nil {
				return actool.Errorf("loot_add failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"loot": lootView(l, true)})
		})
}

func (t *ToolSet) lootList() actool.CoreTool {
	return t.readExpTool("loot_list",
		"List the material this task has collected (hashes, tickets, keys, certificates, cookies, tokens, API keys), newest first. Metadata only by default: each entry carries value_set=true when a secret is stored, and the secret itself is not returned. Check this before re-collecting: the same hash is one entry. Use loot_get with an id when you actually need one value.",
		obj(map[string]any{
			"kind":        map[string]any{"type": "string", "description": "optional kind filter", "enum": append([]string{"all"}, db.TaskLootKinds()...)},
			"host":        str("optional host filter (exact, case-insensitive)"),
			"limit":       intp("page size, default 50, max 500"),
			"with_values": map[string]any{"type": "boolean", "description": "decrypt every value in the page (default false). Prefer loot_get for one entry: it keeps the other secrets out of your context."},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind       string `json:"kind"`
				Host       string `json:"host"`
				Limit      int    `json:"limit"`
				WithValues bool   `json:"with_values"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &a)
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			limit := clampPageSize(a.Limit, lootToolDefaultLimit, lootToolMaxLimit)
			store := t.ts.Loot(taskID)
			items, err := store.ListOptions(ctx, db.TaskLootListOptions{
				Kind: a.Kind, Host: a.Host, Limit: limit, WithValues: a.WithValues,
			})
			if err != nil {
				return actool.Errorf("loot_list failed: " + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(items))
			for i := range items {
				out = append(out, lootView(&items[i], !a.WithValues))
			}
			body := map[string]any{"count": len(out), "loot": out}
			if total, cerr := store.Count(ctx, a.Kind, a.Host); cerr == nil {
				body["total"] = total
				if total > len(out) {
					body["truncated"] = total - len(out)
				}
			}
			return jsonResult(body)
		})
}

// Page sizes for the campaign read tools: small enough that a listing cannot
// fill the context, large enough that a real engagement fits in one page.
const (
	lootToolDefaultLimit    = 50
	lootToolMaxLimit        = 500
	sessionToolDefaultLimit = 50
	sessionToolMaxLimit     = 500
	authzToolDefaultLimit   = 500
	authzToolMaxLimit       = 5000
)

// clampPageSize applies a default and a ceiling to a caller-supplied page size.
func clampPageSize(want, def, max int) int {
	if want <= 0 {
		want = def
	}
	if max > 0 && want > max {
		want = max
	}
	return want
}

// lootGet is the single-entry door to a sealed value. loot_add and loot_list
// never return one: a listing that carries every secret puts all of them in the
// model context, where they are logged, replayed and summarised.
func (t *ToolSet) lootGet() actool.CoreTool {
	return t.readExpTool("loot_get",
		"Read one stored secret by id (from loot_list). This is the only tool that returns the material itself, so it is one call per value: ask for what you are about to use.",
		obj(map[string]any{
			"loot_id": idp("task_loot.id from loot_list"),
		}, "loot_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				LootID json.RawMessage `json:"loot_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			id := pid(a.LootID)
			if id == 0 {
				return actool.Errorf("loot_id is required"), nil
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			l, err := t.ts.Loot(taskID).Get(ctx, id)
			if err != nil {
				return actool.Errorf("loot_get failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"loot": lootView(l, false)})
		})
}

// lootView renders one entry. redact drops the value itself, keeping only its
// length, so a caller that only needs inventory does not pull secrets into the
// model context.
func lootView(l *db.TaskLoot, redact bool) map[string]any {
	if l == nil {
		return nil
	}
	m := map[string]any{
		"id":     l.ID,
		"kind":   l.Kind,
		"source": l.Source,
	}
	if l.Host != "" {
		m["host"] = l.Host
	}
	if l.Domain != "" {
		m["domain"] = l.Domain
	}
	if l.Username != "" {
		m["username"] = l.Username
	}
	if l.UsableFor != "" {
		m["usable_for"] = l.UsableFor
	}
	if l.Note != "" {
		m["note"] = l.Note
	}
	if redact {
		// value_set says "a secret is stored here" without carrying it. A metadata
		// read (WithValues=false) leaves Value empty, so a length is only known when
		// the caller asked for values.
		m["value_set"] = l.ValueSet || l.Value != ""
		if l.Value != "" {
			m["value_len"] = len(l.Value)
		}
	} else {
		m["value"] = l.Value
	}
	return m
}

// --- sessions ---

func (t *ToolSet) sessionAdd() actool.CoreTool {
	return t.writeExpTool("session_add",
		"Record a foothold the engagement holds: an SSH shell, an SMB connection with a valid credential, an LDAP bind, a database login, a WinRM shell. Call it immediately after authentication succeeds, before you use the session, so the foothold survives this run. "+
			"shell_session_id is the tmux session from shell_open inside the worker: pass it when the foothold is an interactive PTY so a later round can reuse it with shell_send instead of authenticating again. credential_id / loot_id reference what you authenticated with (task_credentials / task_loot ids), never the secret itself. "+
			"The same (proto, host, port, identity) is one session: re-authenticating updates it. "+
			"Returns: {session:{id, proto, host, port, identity, privilege, status}}.",
		obj(map[string]any{
			"proto":            map[string]any{"type": "string", "enum": db.TaskSessionKinds(), "description": "protocol the foothold speaks"},
			"host":             str("host the foothold is on"),
			"port":             intp("port (default 0 = the protocol default)"),
			"identity":         str("the account/identity you authenticated as"),
			"credential_id":    idp("optional task_credentials.id used"),
			"loot_id":          idp("optional task_loot.id used (hash, key, ticket)"),
			"shell_session_id": str("optional tmux session id from shell_open, e.g. s3"),
			"privilege":        str("optional: what the session can do, e.g. 'local_admin', 'domain_user', 'sa'"),
			"status":           map[string]any{"type": "string", "enum": []string{"open", "closed", "lost"}, "description": "default open"},
			"notes":            str("optional note"),
			"evidence_node_id": idp("optional fact node id proving the authentication"),
		}, "proto", "host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a db.TaskSessionInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			s, err := t.ts.Sessions(taskID).Upsert(ctx, a)
			if err != nil {
				return actool.Errorf("session_add failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"session": sessionView(s)})
		})
}

func (t *ToolSet) sessionList() actool.CoreTool {
	return t.readExpTool("session_list",
		"List the footholds this task holds (open first). Read it before authenticating again: an existing session with has_shell=true and a shell_session_id can be driven with shell_send. status=open only means the authentication succeeded - it is not a live shell. When has_shell is false, run shell_list or shell_open before shell_send instead of assuming a PTY is attached.",
		obj(map[string]any{
			"status": map[string]any{"type": "string", "enum": []string{"all", "open", "closed", "lost"}, "description": "default all"},
			"limit":  intp("page size, default 50, max 500"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Status string `json:"status"`
				Limit  int    `json:"limit"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &a)
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			limit := clampPageSize(a.Limit, sessionToolDefaultLimit, sessionToolMaxLimit)
			store := t.ts.Sessions(taskID)
			items, err := store.ListLimit(ctx, a.Status, limit)
			if err != nil {
				return actool.Errorf("session_list failed: " + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(items))
			for i := range items {
				out = append(out, sessionView(&items[i]))
			}
			body := map[string]any{"count": len(out), "sessions": out}
			if total, cerr := store.Count(ctx, a.Status); cerr == nil {
				body["total"] = total
				if total > len(out) {
					body["truncated"] = total - len(out)
				}
			}
			return jsonResult(body)
		})
}

func (t *ToolSet) sessionUpdate() actool.CoreTool {
	return t.writeExpTool("session_update",
		"Move a foothold's lifecycle: closed when you deliberately disconnected, lost when it stopped working (credential rotated, host rebooted), open when it is usable again. Pass shell_session_id to bind or replace the tmux handle after reopening. Keep the row: a closed session is still part of what the engagement held.",
		obj(map[string]any{
			"session_id":       idp("task session id"),
			"status":           map[string]any{"type": "string", "enum": []string{"open", "closed", "lost"}},
			"shell_session_id": str("optional tmux session id to bind/replace"),
			"notes":            str("optional note, e.g. why it was lost"),
		}, "session_id", "status"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SessionID      json.RawMessage `json:"session_id"`
				Status         string          `json:"status"`
				ShellSessionID string          `json:"shell_session_id"`
				Notes          string          `json:"notes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			id := pid(a.SessionID)
			if id == 0 {
				return actool.Errorf("session_id is required"), nil
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			store := t.ts.Sessions(taskID)
			if err := store.SetStatus(ctx, id, a.Status, a.Notes); err != nil {
				return actool.Errorf("session_update failed: " + err.Error()), nil
			}
			if strings.TrimSpace(a.ShellSessionID) != "" {
				if err := store.AttachShell(ctx, id, a.ShellSessionID); err != nil {
					return actool.Errorf("session_update: shell handle not bound: " + err.Error()), nil
				}
			}
			items, _ := store.ListLimit(ctx, "all", sessionToolDefaultLimit)
			out := make([]map[string]any, 0, len(items))
			for i := range items {
				out = append(out, sessionView(&items[i]))
			}
			return jsonResult(map[string]any{"session_id": id, "status": a.Status, "sessions": out})
		})
}

func sessionView(s *db.TaskSession) map[string]any {
	if s == nil {
		return nil
	}
	m := map[string]any{
		"id":      s.ID,
		"proto":   s.Proto,
		"host":    s.Host,
		"status":  s.Status,
		"updated": s.UpdatedAt,
		// status=open means the authentication succeeded; has_shell means a PTY is
		// actually attached. Writing to a session without one fails, so the reader
		// must see both. Computed from the handle so a freshly upserted row (which
		// does not go through the list path) reports it too.
		"has_shell": s.HasShell || strings.TrimSpace(s.ShellSessionID) != "",
	}
	if s.Port > 0 {
		m["port"] = s.Port
	}
	if s.Identity != "" {
		m["identity"] = s.Identity
	}
	if s.Privilege != "" {
		m["privilege"] = s.Privilege
	}
	if s.ShellSessionID != "" {
		m["shell_session_id"] = s.ShellSessionID
	}
	if s.CredentialID != nil {
		m["credential_id"] = *s.CredentialID
	}
	if s.LootID != nil {
		m["loot_id"] = *s.LootID
	}
	if s.Notes != "" {
		m["notes"] = s.Notes
	}
	return m
}

// --- pivots ---

func (t *ToolSet) pivotAdd() actool.CoreTool {
	return t.writeExpTool("pivot_add",
		"Record how the engagement reaches a network it was not given directly: a SOCKS proxy on a compromised host, an SSH tunnel, a VPN route, or chaining through an existing session. Call it once the tunnel actually works, with the proxy URL you can hand to a tool, so a later round does not rediscover it. "+
			"proxy may carry userinfo and is encrypted at rest. The same (from_host, to_cidr, method) is one pivot: re-establishing updates it. "+
			"Returns: {pivot:{id, from_host, to_cidr, method, proxy_set, status}} - the proxy URL is not echoed back; pivot_get reads it when a tool needs it.",
		obj(map[string]any{
			"from_host":        str("the foothold host the traffic leaves through"),
			"to_cidr":          str("the network the pivot reaches, e.g. 10.0.1.0/24"),
			"method":           map[string]any{"type": "string", "enum": db.TaskPivotMethods(), "description": "default socks"},
			"proxy":            str("optional proxy URL a tool can use, e.g. socks5://127.0.0.1:1080 (may carry user:pass)"),
			"via_session_id":   idp("optional task_sessions.id the tunnel runs through"),
			"status":           map[string]any{"type": "string", "enum": []string{"active", "stale", "closed"}, "description": "default active"},
			"notes":            str("optional note"),
			"evidence_node_id": idp("optional fact node id proving the pivot works"),
		}, "from_host", "to_cidr"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a db.TaskPivotInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			p, err := t.ts.Pivots(taskID).Upsert(ctx, a)
			if err != nil {
				return actool.Errorf("pivot_add failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"pivot": pivotView(p, true)})
		})
}

func (t *ToolSet) pivotList() actool.CoreTool {
	return t.readExpTool("pivot_list",
		"List the pivots this task established, active first. Read it before building a new tunnel: an active pivot already reaches that network. proxy_set=true means a proxy URL is stored; the URL itself (which may embed user:pass) is only returned by pivot_get.",
		obj(map[string]any{
			"status": map[string]any{"type": "string", "enum": []string{"all", "active", "stale", "closed"}, "description": "default all"},
			"limit":  intp("page size, default 50, max 500"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Status string `json:"status"`
				Limit  int    `json:"limit"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &a)
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			limit := clampPageSize(a.Limit, sessionToolDefaultLimit, sessionToolMaxLimit)
			store := t.ts.Pivots(taskID)
			items, err := store.ListOptions(ctx, db.TaskPivotListOptions{Status: a.Status, Limit: limit})
			if err != nil {
				return actool.Errorf("pivot_list failed: " + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(items))
			for i := range items {
				out = append(out, pivotView(&items[i], true))
			}
			body := map[string]any{"count": len(out), "pivots": out}
			if total, cerr := store.Count(ctx, a.Status); cerr == nil {
				body["total"] = total
				if total > len(out) {
					body["truncated"] = total - len(out)
				}
			}
			return jsonResult(body)
		})
}

// pivotGet is the single-entry door to a pivot proxy URL, for the same reason
// loot_get exists: the URL may carry credentials and a listing must not.
func (t *ToolSet) pivotGet() actool.CoreTool {
	return t.readExpTool("pivot_get",
		"Read one pivot by id (from pivot_list), including the proxy URL a tool can use. One call per pivot you are about to route through.",
		obj(map[string]any{
			"pivot_id": idp("task_pivots.id from pivot_list"),
		}, "pivot_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				PivotID json.RawMessage `json:"pivot_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			id := pid(a.PivotID)
			if id == 0 {
				return actool.Errorf("pivot_id is required"), nil
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			p, err := t.ts.Pivots(taskID).Get(ctx, id)
			if err != nil {
				return actool.Errorf("pivot_get failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"pivot": pivotView(p, false)})
		})
}

func pivotView(p *db.TaskPivot, redactProxy bool) map[string]any {
	if p == nil {
		return nil
	}
	m := map[string]any{
		"id":        p.ID,
		"from_host": p.FromHost,
		"to_cidr":   p.ToCIDR,
		"method":    p.Method,
		"status":    p.Status,
	}
	if redactProxy {
		// proxy_set, never the URL: it may embed user:pass. pivot_get is the door.
		m["proxy_set"] = p.ProxySet || p.Proxy != ""
	} else if p.Proxy != "" {
		m["proxy"] = p.Proxy
	}
	if p.ViaSessionID != nil {
		m["via_session_id"] = *p.ViaSessionID
	}
	if p.Notes != "" {
		m["notes"] = p.Notes
	}
	return m
}

// --- authorization matrix ---

func (t *ToolSet) authzRecord() actool.CoreTool {
	return t.writeExpTool("authz_matrix_record",
		"Record one cell of the authorization matrix: what one identity got for one (method, url). Call it after authz_diff or any manual two-identity test, so coverage is a table and not a memory. A BOLA/BFLA report needs the whole identity x object matrix; without it every round re-tests the same cells. "+
			"verdict: allowed (this identity may do it), denied (403/401/redirect to login), different (the responses differed in a way that may be a leak - a lead, not a finding), unknown (could not tell). Set baseline_identity to the account the object belongs to and object_owner when known; that is what turns 'different' into a proven access-control bug. "+
			"The same (identity, method, url) is one cell: a re-test replaces its verdict. "+
			"Returns: {cell:{...}, summary:{total, by_verdict, urls, identities}}.",
		obj(map[string]any{
			"identity":          str("which identity/account produced this response (a name you can map back, e.g. 'userA', 'anon', 'admin at corp')"),
			"method":            str("HTTP method, default GET"),
			"url":               str("the absolute URL tested"),
			"status":            intp("the HTTP status this identity got"),
			"verdict":           map[string]any{"type": "string", "enum": db.AuthzVerdicts(), "description": "default unknown"},
			"baseline_identity": str("optional: the identity the object belongs to"),
			"object_owner":      str("optional: who owns the object, when known"),
			"finding_node_id":   idp("optional finding node id once this cell is a proven finding"),
			"evidence_node_id":  idp("optional fact node id with the request/response proof"),
			"notes":             str("optional note"),
		}, "identity", "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a db.TaskAuthzInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			store := t.ts.AuthzMatrix(taskID)
			cell, err := store.Record(ctx, a)
			if err != nil {
				return actool.Errorf("authz_matrix_record failed: " + err.Error()), nil
			}
			body := map[string]any{"cell": authzCellView(cell)}
			if sum, serr := store.Summary(ctx); serr == nil {
				body["summary"] = authzSummaryView(sum)
			}
			return jsonResult(body)
		})
}

func (t *ToolSet) authzMatrix() actool.CoreTool {
	return t.readExpTool("authz_matrix",
		"Read the authorization matrix this task built: which identity was tested against which (method, url), with the verdict. Use it to find untested cells (an object tested as one identity but not as another is still open) and to state access-control coverage in the report. verdict=different entries are leads, not findings.",
		obj(map[string]any{
			"verdict":  map[string]any{"type": "string", "enum": append([]string{"all"}, db.AuthzVerdicts()...), "description": "filter by verdict, default all"},
			"url_like": str("optional URL substring filter"),
			"limit":    intp("page size, default 500, max 5000"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Verdict string `json:"verdict"`
				URLLike string `json:"url_like"`
				Limit   int    `json:"limit"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &a)
			}
			taskID, err := t.campaignTaskID()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			limit := clampPageSize(a.Limit, authzToolDefaultLimit, authzToolMaxLimit)
			store := t.ts.AuthzMatrix(taskID)
			cells, err := store.ListLimit(ctx, a.Verdict, a.URLLike, limit)
			if err != nil {
				return actool.Errorf("authz_matrix failed: " + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(cells))
			for i := range cells {
				out = append(out, authzCellView(&cells[i]))
			}
			// summary is separate from the page: total and by_verdict describe the
			// whole matrix even when cells is truncated.
			body := map[string]any{"count": len(out), "cells": out}
			if sum, serr := store.Summary(ctx); serr == nil {
				body["summary"] = authzSummaryView(sum)
				if sum.Total > len(out) {
					body["truncated"] = sum.Total - len(out)
				}
			}
			return jsonResult(body)
		})
}

func authzCellView(c *db.TaskAuthzCell) map[string]any {
	if c == nil {
		return nil
	}
	m := map[string]any{
		"id":       c.ID,
		"identity": c.Identity,
		"method":   c.Method,
		"url":      c.URL,
		"verdict":  c.Verdict,
	}
	if c.Status > 0 {
		m["status"] = c.Status
	}
	if c.BaselineIdentity != "" {
		m["baseline_identity"] = c.BaselineIdentity
	}
	if c.ObjectOwner != "" {
		m["object_owner"] = c.ObjectOwner
	}
	if c.FindingNodeID != nil {
		m["finding_node_id"] = *c.FindingNodeID
	}
	if c.Notes != "" {
		m["notes"] = c.Notes
	}
	return m
}

func authzSummaryView(s *db.AuthzSummary) map[string]any {
	if s == nil {
		return nil
	}
	m := map[string]any{
		"total":      s.Total,
		"by_verdict": s.ByVerdict,
		"urls":       s.URLs,
		"identities": s.Identities,
	}
	if len(s.Different) > 0 {
		leads := make([]map[string]any, 0, len(s.Different))
		for i := range s.Different {
			leads = append(leads, authzCellView(&s.Different[i]))
		}
		m["different"] = leads
	}
	return m
}
