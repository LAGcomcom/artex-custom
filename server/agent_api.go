package server

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

// The launcher agent API is a dedicated surface for the ARTX launcher's
// built-in agent. It authenticates with its own bearer token
// (keyDir/agent.token) and is reachable only under /api/agent/; the token
// never authenticates an operator route.
const (
	agentAPIPrefix     = "/api/agent/"
	agentActorName     = "launcher-agent"
	agentTokenFilename = "agent.token"
	agentTokenBytes    = 48
	agentTokenMinLen   = 32
)

var agentWriteActions = []string{"create_task", "control_task", "extend_task", "start_retest", "add_scope", "patch_finding"}

// loadOrCreateAgentToken reads keyDir/agent.token or generates a new random
// token there. An existing token file is never overwritten; a file shorter
// than agentTokenMinLen is an error so a truncated token is not silently used.
func loadOrCreateAgentToken(keyDir string) (token, path string, err error) {
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return "", "", fmt.Errorf("create agent token dir: %w", err)
	}
	_ = os.Chmod(keyDir, 0o700)
	path = filepath.Join(keyDir, agentTokenFilename)
	data, rerr := os.ReadFile(path)
	if rerr == nil {
		token = strings.TrimSpace(string(data))
		if len(token) < agentTokenMinLen {
			return "", "", fmt.Errorf("agent token %s is shorter than %d bytes; fix or remove it (it is never overwritten)", path, agentTokenMinLen)
		}
		return token, path, nil
	}
	if !os.IsNotExist(rerr) {
		return "", "", fmt.Errorf("read agent token: %w", rerr)
	}
	buf := make([]byte, agentTokenBytes)
	for i := range buf {
		n, gerr := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if gerr != nil {
			return "", "", fmt.Errorf("generate agent token: %w", gerr)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := writeNewJWTKey(path, buf); err != nil {
		return "", "", fmt.Errorf("write agent token: %w", err)
	}
	log.Printf("[auth] new agent token written to %s", path)
	return string(buf), path, nil
}

// agentTokenOK reports whether tok is the dedicated launcher-agent token.
func (s *Server) agentTokenOK(tok string) bool {
	if tok == "" || s.agentToken == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(s.agentToken)) == 1
}

// registerAgentRoutes wires the /api/agent/ surface. Read routes reuse the
// operator handlers where the response shape already fits; the dedicated
// routes add the agent-oriented views (overview, task brief, finding dossier,
// evidence bodies, traffic digest) and one write gateway (dispatch).
func (s *Server) registerAgentRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/agent/whoami", perm.Authenticated, s.agentPing)
	s.handle(mux, "GET /api/agent/overview", perm.Authenticated, s.agentOverview)
	s.handle(mux, "GET /api/agent/approvals", perm.Authenticated, s.agentApprovals)
	s.handle(mux, "GET /api/agent/tasks", perm.Authenticated, s.listTasks)
	s.handle(mux, "GET /api/agent/tasks/{id}", perm.Authenticated, s.agentTaskBrief)
	s.handle(mux, "GET /api/agent/findings", perm.Authenticated, s.findings)
	s.handle(mux, "GET /api/agent/findings/{id}", perm.Authenticated, s.agentFindingDossier)
	s.handle(mux, "GET /api/agent/findings/{id}/evidence", perm.Authenticated, s.agentFindingEvidence)
	s.handle(mux, "GET /api/agent/traffic", perm.Authenticated, s.getTraffic)
	s.handle(mux, "GET /api/agent/traffic/{id}", perm.Authenticated, s.agentTrafficDigest)
	s.handle(mux, "GET /api/agent/assets", perm.Authenticated, s.listAssets)
	s.handle(mux, "GET /api/agent/logs", perm.Authenticated, s.getLogs)
	s.handle(mux, "GET /api/agent/activity", perm.Authenticated, s.activity)
	s.handle(mux, "GET /api/agent/report", perm.Authenticated, s.getReport)
	s.handle(mux, "POST /api/agent/dispatch", perm.Authenticated, s.agentDispatch)
}

// agentPing is GET /api/agent/whoami: identity of the caller, server version
// and the write actions the dispatch gateway accepts.
func (s *Server) agentPing(w http.ResponseWriter, r *http.Request) {
	p, _ := requestPrincipal(r)
	writeJSON(w, 200, map[string]any{
		"ok":            true,
		"actor":         p.Username,
		"auth_method":   p.Method,
		"version":       BuildVersion,
		"token_file":    s.agentTokenPath,
		"server_time":   time.Now().UTC().Format(time.RFC3339),
		"api_prefix":    agentAPIPrefix,
		"write_actions": agentWriteActions,
	})
}

// agentOverview is GET /api/agent/overview: one compact snapshot of the
// instance (tasks by status, findings stats, pending approvals, traffic).
func (s *Server) agentOverview(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"version":      BuildVersion,
	}
	if s.engine != nil {
		out["engine_ready"] = s.engine.Ready()
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	pg := s.m.pg
	tasks := s.m.List()
	byStatus := map[string]int{}
	for _, t := range tasks {
		byStatus[s.resolvedTaskStatus(t)]++
	}
	active := ""
	if at := s.m.ActiveTask(); at != nil {
		active = at.ID
	}
	out["tasks"] = map[string]any{"total": len(tasks), "by_status": byStatus, "active": active}
	if st, err := pg.FindingStats(); err == nil {
		out["findings"] = st
	}
	if pending, err := pg.ListPendingIntercepts(); err == nil {
		out["pending_approvals"] = len(pending)
	}
	if tr := s.m.Traffic(); tr != nil {
		if n, err := tr.Count(); err == nil {
			out["traffic_exchanges"] = n
		}
		out["traffic_enabled"] = s.m.TrafficEnabled()
		out["traffic_proxy"] = tr.ProxyAddr()
	}
	out["token_file"] = s.agentTokenPath
	writeJSON(w, 200, out)
}

// agentApprovals is GET /api/agent/approvals: read-only view of pending
// intercept approvals with their risk score. Decisions stay operator-only.
func (s *Server) agentApprovals(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	pending, err := pg.ListPendingIntercepts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]interceptPendingDTO, 0, len(pending))
	for _, p := range pending {
		out = append(out, pendingDTO(p))
	}
	writeJSON(w, 200, map[string]any{"pending": out, "count": len(out)})
}

// agentTaskBrief is GET /api/agent/tasks/{id}: the task card plus outcome,
// goals, constraints, scope, coverage/frontier and pending-approval summary.
func (s *Server) agentTaskBrief(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	dto := taskDTO(t, s.resolvedTaskStatus(t))
	if metrics, err := pg.TaskListMetrics(t.ExpID); err == nil {
		s.applyTaskMetrics(&dto, t, metrics)
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	if blocker, err := pg.TaskArchiveBlocker(taskID); err == nil {
		applyTaskArchiveBlockerID(&dto, blocker)
	}
	if t.Store != nil {
		if progress, err := t.Store.PlanningProgress(r.Context()); err == nil {
			dto.Planning = planningDTO(progress)
		}
	}
	out := map[string]any{"task": dto}
	if outcome, err := pg.TaskOutcome(r.Context(), taskID); err == nil {
		out["outcome"] = outcome
	}
	if t.Store != nil {
		if goals, err := t.Store.ListByKind(db.KindGoal, 200); err == nil {
			out["goals"] = goalDTOs(goals)
		}
		if constraints, err := t.Store.ListConstraints(); err == nil {
			out["constraints"] = constraintDTOs(constraints)
		}
	}
	if as := s.m.Assets(); as != nil {
		if scope, err := as.ListTaskScopeWithSources(taskID); err == nil {
			out["scope"] = scope
		}
		if t.CoverageEnabled {
			if cov, err := as.TaskCoverageWithSources(taskID); err == nil {
				cov.Enabled = true
				out["coverage"] = cov
			}
			if t.TaskMode == db.TaskModeCoverage {
				if _, _, err := as.RefreshFrontierFromTaskAssets(taskID); err == nil {
					if frontier, ferr := as.CoverageFrontierSummary(taskID, 50); ferr == nil {
						out["frontier"] = frontier
					}
				}
			}
		}
	}
	if summary, err := pg.TaskInterceptPendingSummary(r.Context(), t.ID); err == nil {
		out["pending_approvals"] = summary
	}
	writeJSON(w, 200, out)
}

// agentFindingDossier is GET /api/agent/findings/{id}: the finding with its
// report, traffic binding metadata, retests and related findings.
func (s *Server) agentFindingDossier(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	assets := s.resolveAssetIDs(f.AssetIDs)
	dto := findingFromDB(f, assets)
	out := map[string]any{"finding": dto}
	if tr, err := pg.GetFindingTraffic(r.Context(), id); err == nil {
		out["traffic"] = trafficSummary(tr)
	}
	if retests, err := pg.ListFindingRetests(id); err == nil {
		out["retests"] = retests
	}
	if related := s.agentRelatedFindings(f); len(related) > 0 {
		out["related_findings"] = related
	}
	writeJSON(w, 200, out)
}

// agentRelatedFindings lists findings in the same task or of the same
// vulnerability class (bounded to 20, newest first), for chaining/combo work.
func (s *Server) agentRelatedFindings(f *db.DBFinding) []map[string]any {
	if s.m == nil || s.m.pg == nil || f == nil {
		return nil
	}
	pg := s.m.pg
	seen := map[int64]bool{f.ID: true}
	out := []map[string]any{}
	add := func(list []*db.DBFinding) {
		for _, x := range list {
			if len(out) >= 20 {
				return
			}
			if x == nil || seen[x.ID] {
				continue
			}
			seen[x.ID] = true
			item := map[string]any{
				"id":        x.ID,
				"name":      db.ResolveFindingName(x.Name, x.Summary, x.VulnClass),
				"severity":  x.Severity,
				"status":    x.Status,
				"vulnclass": x.VulnClass,
				"summary":   agentClipText(x.Summary, 240),
			}
			if x.TaskID != nil {
				item["task_id"] = *x.TaskID
			}
			out = append(out, item)
		}
	}
	if f.TaskID != nil {
		if list, err := pg.ListFindingsFiltered(db.FindingFilter{TaskID: i64s(*f.TaskID)}, 30); err == nil {
			add(list)
		}
	}
	if f.VulnClass != "" && len(out) < 20 {
		if list, err := pg.ListFindingsFiltered(db.FindingFilter{VulnClass: f.VulnClass}, 30); err == nil {
			add(list)
		}
	}
	return out
}

// agentFindingEvidence is GET /api/agent/findings/{id}/evidence: the finding's
// bound traffic snapshots and their bodies. Without binding it returns every
// binding with 4 KiB previews of request and response; with ?binding=<id> it
// pages one side (?side=request|response&offset=&length= up to 8192 bytes).
func (s *Server) agentFindingEvidence(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	tr, err := pg.GetFindingTraffic(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	store := s.evidenceStore()
	q := r.URL.Query()
	bid, _ := strconv.ParseInt(q.Get("binding"), 10, 64)
	side := strings.ToLower(strings.TrimSpace(q.Get("side")))
	offset, _ := strconv.ParseInt(q.Get("offset"), 10, 64)
	length, _ := strconv.ParseInt(q.Get("length"), 10, 64)
	if length <= 0 || length > 8192 {
		length = 8192
	}
	if offset < 0 {
		offset = 0
	}
	if bid > 0 {
		var binding *db.FindingTrafficBinding
		for i := range tr.Bindings {
			if tr.Bindings[i].ID == bid {
				binding = &tr.Bindings[i]
				break
			}
		}
		if binding == nil {
			writeErr(w, 404, "binding not found")
			return
		}
		sides := []string{"request", "response"}
		switch side {
		case "request", "response":
			sides = []string{side}
		case "":
		default:
			writeErr(w, 400, "side must be request or response")
			return
		}
		out := map[string]any{"binding": binding}
		for _, sd := range sides {
			pv, perr := readEvidencePreview(store, binding.Snapshot, sd, offset, length)
			if perr != nil {
				out[sd] = map[string]any{"error": perr.Error()}
				continue
			}
			out[sd] = pv
		}
		writeJSON(w, 200, out)
		return
	}
	items := make([]map[string]any, 0, len(tr.Bindings))
	for i := range tr.Bindings {
		b := tr.Bindings[i]
		item := map[string]any{"binding": b}
		if pv, perr := readEvidencePreview(store, b.Snapshot, "request", 0, 4096); perr == nil {
			item["request_preview"] = pv
		}
		if pv, perr := readEvidencePreview(store, b.Snapshot, "response", 0, 4096); perr == nil {
			item["response_preview"] = pv
		}
		items = append(items, item)
	}
	writeJSON(w, 200, map[string]any{
		"finding_id": i64s(id),
		"version":    tr.Version,
		"bindings":   items,
	})
}

// agentTrafficDigest is GET /api/agent/traffic/{id}: one recorded exchange
// (metadata plus request/response). Bodies are clipped unless ?full=1.
func (s *Server) agentTrafficDigest(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	id := r.PathValue("id")
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	req, resp, err := tr.Get(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	out := map[string]any{}
	if meta, merr := tr.Meta(id); merr == nil {
		out["meta"] = meta
	}
	if r.URL.Query().Get("full") == "1" {
		out["request"] = req
		out["response"] = resp
	} else {
		out["request"] = agentClipText(req, 16384)
		out["response"] = agentClipText(resp, 32768)
		out["clipped"] = true
	}
	if count, kind, serr := tr.StreamInfo(id); serr == nil && kind != "" {
		out["stream_count"] = count
		out["stream_kind"] = kind
	}
	writeJSON(w, 200, out)
}

// agentClipText truncates text at a rune boundary, appending a size note.
func agentClipText(text string, max int) string {
	if max <= 0 || len(text) <= max {
		return text
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + fmt.Sprintf("\n…[truncated %d bytes]", len(text)-cut)
}

// agentDispatchRequest is the envelope of POST /api/agent/dispatch:
// {"action": "...", "params": {...}}. When params is omitted, every other
// top-level field is used as params.
type agentDispatchRequest struct {
	Action string          `json:"action"`
	Params json.RawMessage `json:"params"`
}

// agentDispatch is the single write gateway for the launcher agent. Each
// action is executed by the same operator handler that serves the UI, so
// validation, audit (decided_by/approver = launcher-agent) and side effects
// stay identical. The inner status and body are returned under {ok,status,result}.
func (s *Server) agentDispatch(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeErr(w, 400, "read body: "+err.Error())
		return
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	var action string
	if v, ok := envelope["action"]; ok {
		_ = json.Unmarshal(v, &action)
	}
	action = strings.ToLower(strings.TrimSpace(action))
	params, ok := envelope["params"]
	if !ok || len(params) == 0 || string(params) == "null" {
		rest := map[string]json.RawMessage{}
		for k, v := range envelope {
			if k == "action" || k == "params" {
				continue
			}
			rest[k] = v
		}
		params, _ = json.Marshal(rest)
	}
	log.Printf("[agent] dispatch action=%s actor=%s", action, s.approver(r))

	switch action {
	case "create_task":
		code, out := agentInvoke(r, s.createTask, nil, params)
		writeAgentDispatchResult(w, code, out)
	case "control_task":
		var p struct {
			TaskID string `json:"task_id"`
			Action string `json:"action"`
		}
		if !agentDecodeParams(w, params, &p) {
			return
		}
		taskID := strings.TrimSpace(p.TaskID)
		if taskID == "" {
			writeErr(w, 400, "task_id is required")
			return
		}
		body, _ := json.Marshal(map[string]any{"action": p.Action})
		code, out := agentInvoke(r, s.control, map[string]string{"id": taskID}, body)
		writeAgentDispatchResult(w, code, out)
	case "extend_task":
		var p struct {
			TaskID  string `json:"task_id"`
			Seconds int    `json:"seconds"`
		}
		if !agentDecodeParams(w, params, &p) {
			return
		}
		taskID := strings.TrimSpace(p.TaskID)
		if taskID == "" {
			writeErr(w, 400, "task_id is required")
			return
		}
		body, _ := json.Marshal(map[string]any{"seconds": p.Seconds})
		code, out := agentInvoke(r, s.extendTaskHandler, map[string]string{"id": taskID}, body)
		writeAgentDispatchResult(w, code, out)
	case "start_retest":
		var p struct {
			FindingID int64  `json:"finding_id"`
			Notes     string `json:"notes"`
		}
		if !agentDecodeParams(w, params, &p) {
			return
		}
		if p.FindingID <= 0 {
			writeErr(w, 400, "finding_id is required")
			return
		}
		body, _ := json.Marshal(map[string]any{"notes": p.Notes})
		code, out := agentInvoke(r, s.startFindingRetest, map[string]string{"id": strconv.FormatInt(p.FindingID, 10)}, body)
		writeAgentDispatchResult(w, code, out)
	case "add_scope":
		var p struct {
			TaskID string `json:"task_id"`
			Kind   string `json:"kind"`
			Value  string `json:"value"`
			Reason string `json:"reason"`
		}
		if !agentDecodeParams(w, params, &p) {
			return
		}
		taskID := strings.TrimSpace(p.TaskID)
		if taskID == "" {
			writeErr(w, 400, "task_id is required")
			return
		}
		body, _ := json.Marshal(map[string]any{"kind": p.Kind, "value": p.Value, "reason": p.Reason})
		code, out := agentInvoke(r, s.taskScopeAdd, map[string]string{"id": taskID}, body)
		writeAgentDispatchResult(w, code, out)
	case "patch_finding":
		var p struct {
			FindingID   int64  `json:"finding_id"`
			Status      string `json:"status"`
			Severity    string `json:"severity"`
			ReportState string `json:"report_state"`
			Name        string `json:"name"`
			VulnClass   string `json:"vulnclass"`
		}
		if !agentDecodeParams(w, params, &p) {
			return
		}
		if p.FindingID <= 0 {
			writeErr(w, 400, "finding_id is required")
			return
		}
		payload := map[string]any{}
		if p.Status != "" {
			payload["status"] = p.Status
		}
		if p.Severity != "" {
			payload["severity"] = p.Severity
		}
		if p.ReportState != "" {
			payload["report_state"] = p.ReportState
		}
		if p.Name != "" {
			payload["name"] = p.Name
		}
		if p.VulnClass != "" {
			payload["vulnclass"] = p.VulnClass
		}
		if len(payload) == 0 {
			writeErr(w, 400, "provide at least one of status/severity/report_state/name/vulnclass")
			return
		}
		body, _ := json.Marshal(payload)
		code, out := agentInvoke(r, s.patchFinding, map[string]string{"id": strconv.FormatInt(p.FindingID, 10)}, body)
		writeAgentDispatchResult(w, code, out)
	default:
		writeErr(w, 400, "unknown action: "+action+" (supported: "+strings.Join(agentWriteActions, ", ")+")")
	}
}

func agentDecodeParams(w http.ResponseWriter, raw []byte, dst any) bool {
	if err := json.Unmarshal(raw, dst); err != nil {
		writeErr(w, 400, "bad params: "+err.Error())
		return false
	}
	return true
}

func writeAgentDispatchResult(w http.ResponseWriter, code int, body []byte) {
	out := map[string]any{"ok": code >= 200 && code < 300, "status": code}
	if len(body) > 0 {
		if json.Valid(body) {
			out["result"] = json.RawMessage(body)
		} else {
			out["result"] = string(body)
		}
	}
	writeJSON(w, code, out)
}

// agentCaptureWriter records a handler's status and body so the dispatch
// gateway can wrap the operator handler's answer.
type agentCaptureWriter struct {
	header http.Header
	status int
	buf    bytes.Buffer
}

func newAgentCaptureWriter() *agentCaptureWriter {
	return &agentCaptureWriter{header: http.Header{}}
}

func (w *agentCaptureWriter) Header() http.Header { return w.header }

func (w *agentCaptureWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}

func (w *agentCaptureWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	return w.buf.Write(p)
}

func (w *agentCaptureWriter) statusCode() int {
	if w.status == 0 {
		return 200
	}
	return w.status
}

// agentInvoke runs an existing operator handler against a cloned request with
// the given path values and JSON body, returning the status and body it wrote.
func agentInvoke(base *http.Request, h http.HandlerFunc, pathValues map[string]string, body []byte) (int, []byte) {
	req := base.Clone(base.Context())
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range pathValues {
		req.SetPathValue(k, v)
	}
	rec := newAgentCaptureWriter()
	h(rec, req)
	return rec.statusCode(), rec.buf.Bytes()
}
