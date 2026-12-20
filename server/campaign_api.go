package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Campaign layer HTTP surface.
//
// The agent tools are how the engagement writes what it obtained; these handlers
// are how the operator reads it. They are read-only by default: a human editing
// a hash in the console is a corruption risk, and every write already has a tool
// the model must justify. The one exception is the session lifecycle
// (PATCH /api/campaign/sessions/{id}), which lets the operator mark a foothold
// stale after a task ends or a sandbox is rebuilt — a correction the model has no
// way to know about.
//
// Loot values and pivot proxies are metadata-only by default: an operator asking
// "what do we have" does not need every secret on screen, and listing a table
// must not decrypt it. Only the explicit ?reveal=1 form returns them, mirroring
// how task_credentials masks passwords. Every listing is paged: ?limit= with a
// per-endpoint default and ceiling, plus total/truncated so "not shown" never
// reads as "does not exist".

func (s *Server) campaignStore(taskID int64) *db.DB {
	if s.m == nil || s.m.pg == nil || taskID <= 0 {
		return nil
	}
	return s.m.pg
}

func (s *Server) campaignTask(w http.ResponseWriter, r *http.Request) (int64, bool) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return 0, false
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "the task id is not numeric")
		return 0, false
	}
	return taskID, true
}

// campaignLimit reads ?limit= with a default and a ceiling. A non-numeric or
// non-positive value falls back to the default rather than failing the read.
func campaignLimit(r *http.Request, def, max int) int {
	n := def
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			n = v
		}
	}
	if max > 0 && n > max {
		n = max
	}
	return n
}

// getCampaignLoot lists the task material. Without reveal=1 it returns metadata
// only: value_set says a secret is stored, the value itself stays sealed.
func (s *Server) getCampaignLoot(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.campaignTask(w, r)
	if !ok {
		return
	}
	pg := s.campaignStore(taskID)
	if pg == nil {
		writeJSON(w, 200, map[string]any{"count": 0, "loot": []any{}})
		return
	}
	kind := r.URL.Query().Get("kind")
	host := r.URL.Query().Get("host")
	reveal := r.URL.Query().Get("reveal") == "1"
	limit := campaignLimit(r, 200, 1000)
	store := pg.Loot(taskID)
	items, err := store.ListOptions(r.Context(), db.TaskLootListOptions{
		Kind: kind, Host: host, Limit: limit, WithValues: reveal,
	})
	if err != nil {
		writeErr(w, 500, "could not read the task loot")
		return
	}
	if reveal {
		s.auditReveal(r, taskID, "loot", "kind="+kind+" host="+host)
	}
	out := make([]map[string]any, 0, len(items))
	for i := range items {
		l := &items[i]
		m := map[string]any{
			"id": l.ID, "kind": l.Kind, "source": l.Source,
			"created_at": l.CreatedAt, "updated_at": l.UpdatedAt,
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
		if reveal {
			m["value"] = l.Value
			m["value_set"] = l.ValueSet || l.Value != ""
		} else {
			// value_set comes from the column; never len() of a ciphertext.
			m["value_set"] = l.ValueSet
		}
		out = append(out, m)
	}
	body := map[string]any{"count": len(out), "loot": out, "revealed": reveal}
	if total, cerr := store.Count(r.Context(), kind, host); cerr == nil {
		body["total"] = total
		if total > len(out) {
			body["truncated"] = true
		}
	}
	writeJSON(w, 200, body)
}

func (s *Server) getCampaignSessions(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.campaignTask(w, r)
	if !ok {
		return
	}
	pg := s.campaignStore(taskID)
	if pg == nil {
		writeJSON(w, 200, map[string]any{"count": 0, "sessions": []any{}})
		return
	}
	status := r.URL.Query().Get("status")
	limit := campaignLimit(r, 200, 1000)
	store := pg.Sessions(taskID)
	items, err := store.ListLimit(r.Context(), status, limit)
	if err != nil {
		writeErr(w, 500, "could not read the task sessions")
		return
	}
	body := map[string]any{"count": len(items), "sessions": items}
	if total, cerr := store.Count(r.Context(), status); cerr == nil {
		body["total"] = total
		if total > len(items) {
			body["truncated"] = true
		}
	}
	writeJSON(w, 200, body)
}

// postCampaignSessionStatus is the one campaign write the console exposes: an
// operator correcting a foothold lifecycle (open/closed/lost) after a task ended
// or a sandbox was rebuilt. Only status and notes are writable.
// campaignSessionPatch is the validated form of the one console write: an id
// and a lifecycle status. It is a pure function so the parameter rules can be
// tested without a live manager.
type campaignSessionPatch struct {
	ID     int64
	Status string
	Notes  string
}

// parseCampaignSessionPatch validates the path id and the JSON body. It returns
// the HTTP status a failure should use (0 on success) and a message. Only the
// three lifecycle values are accepted: this endpoint exists to correct a
// foothold state, not to edit an arbitrary session row.
func parseCampaignSessionPatch(idRaw string, body []byte) (campaignSessionPatch, int, string) {
	id, err := strconv.ParseInt(strings.TrimSpace(idRaw), 10, 64)
	if err != nil || id <= 0 {
		return campaignSessionPatch{}, 400, "session id is required"
	}
	var a struct {
		Status string `json:"status"`
		Notes  string `json:"notes"`
	}
	if err := json.Unmarshal(body, &a); err != nil {
		return campaignSessionPatch{}, 400, "invalid JSON body"
	}
	status := strings.ToLower(strings.TrimSpace(a.Status))
	if status != "open" && status != "closed" && status != "lost" {
		return campaignSessionPatch{}, 400, "status must be open, closed or lost"
	}
	return campaignSessionPatch{ID: id, Status: status, Notes: strings.TrimSpace(a.Notes)}, 0, ""
}

func (s *Server) postCampaignSessionStatus(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.campaignTask(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeErr(w, 400, "could not read the request body")
		return
	}
	a, code, msg := parseCampaignSessionPatch(r.PathValue("id"), body)
	if code != 0 {
		writeErr(w, code, msg)
		return
	}
	id := a.ID
	pg := s.campaignStore(taskID)
	if pg == nil {
		writeErr(w, 404, "no active task")
		return
	}
	store := pg.Sessions(taskID)
	if err := store.SetStatus(r.Context(), id, a.Status, a.Notes); err != nil {
		if strings.Contains(err.Error(), "not found") {
			writeErr(w, 404, "session not found")
			return
		}
		writeErr(w, 500, "could not update the session")
		return
	}
	updated, err := store.Get(r.Context(), id)
	if err != nil {
		writeErr(w, 500, "could not read the updated session")
		return
	}
	writeJSON(w, 200, map[string]any{"session": updated})
}

func (s *Server) getCampaignPivots(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.campaignTask(w, r)
	if !ok {
		return
	}
	pg := s.campaignStore(taskID)
	if pg == nil {
		writeJSON(w, 200, map[string]any{"count": 0, "pivots": []any{}})
		return
	}
	status := r.URL.Query().Get("status")
	reveal := r.URL.Query().Get("reveal") == "1"
	limit := campaignLimit(r, 200, 1000)
	store := pg.Pivots(taskID)
	items, err := store.ListOptions(r.Context(), db.TaskPivotListOptions{
		Status: status, Limit: limit, WithProxy: reveal,
	})
	if err != nil {
		writeErr(w, 500, "could not read the task pivots")
		return
	}
	// A proxy URL can carry user:pass; the console shows whether one is set, and
	// the reveal form returns it for an operator who needs to copy it.
	if reveal {
		s.auditReveal(r, taskID, "pivot_proxy", "status="+status)
	}
	out := make([]map[string]any, 0, len(items))
	for i := range items {
		p := &items[i]
		m := map[string]any{
			"id": p.ID, "from_host": p.FromHost, "to_cidr": p.ToCIDR,
			"method": p.Method, "status": p.Status, "created_at": p.CreatedAt,
			"proxy_set": p.ProxySet,
		}
		if reveal && p.Proxy != "" {
			m["proxy"] = p.Proxy
		}
		if p.ViaSessionID != nil {
			m["via_session_id"] = *p.ViaSessionID
		}
		if p.Notes != "" {
			m["notes"] = p.Notes
		}
		out = append(out, m)
	}
	body := map[string]any{"count": len(out), "pivots": out, "revealed": reveal}
	if total, cerr := store.Count(r.Context(), status); cerr == nil {
		body["total"] = total
		if total > len(out) {
			body["truncated"] = true
		}
	}
	writeJSON(w, 200, body)
}

func (s *Server) getCampaignAuthz(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.campaignTask(w, r)
	if !ok {
		return
	}
	pg := s.campaignStore(taskID)
	if pg == nil {
		writeJSON(w, 200, map[string]any{"count": 0, "cells": []any{}})
		return
	}
	store := pg.AuthzMatrix(taskID)
	limit := campaignLimit(r, 500, 5000)
	cells, err := store.ListLimit(r.Context(), r.URL.Query().Get("verdict"), r.URL.Query().Get("url_like"), limit)
	if err != nil {
		writeErr(w, 500, "could not read the authorization matrix")
		return
	}
	body := map[string]any{"count": len(cells), "cells": cells}
	if sum, serr := store.Summary(r.Context()); serr == nil {
		body["summary"] = sum
		body["total"] = sum.Total
		if sum.Total > len(cells) {
			body["truncated"] = true
		}
	}
	writeJSON(w, 200, body)
}

func (s *Server) getCampaignEvidence(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.campaignTask(w, r)
	if !ok {
		return
	}
	pg := s.campaignStore(taskID)
	if pg == nil {
		writeJSON(w, 200, map[string]any{"count": 0, "evidence": []any{}})
		return
	}
	withTranscript := r.URL.Query().Get("reveal") == "1"
	if withTranscript {
		s.auditReveal(r, taskID, "protocol_evidence", "proto="+r.URL.Query().Get("proto"))
	}
	limit := campaignLimit(r, 200, 1000)
	// An unknown proto is a filter that matches nothing, not a server fault: the
	// console may hold an older option list and must not get a 500 for it.
	items, err := pg.ProtocolEvidence(taskID).ListLimit(r.Context(), r.URL.Query().Get("proto"), withTranscript, limit)
	if err != nil {
		writeErr(w, 500, "could not read the task protocol evidence")
		return
	}
	out := make([]map[string]any, 0, len(items))
	for i := range items {
		e := &items[i]
		m := map[string]any{
			"id": e.ID, "proto": e.Proto, "captured_at": e.CapturedAt,
		}
		if e.Host != "" {
			m["host"] = e.Host
		}
		if e.Port > 0 {
			m["port"] = e.Port
		}
		if e.Tool != "" {
			m["tool"] = e.Tool
		}
		if e.Command != "" {
			m["command"] = e.Command
		}
		if e.ExitCode != nil {
			m["exit_code"] = *e.ExitCode
		}
		if e.Notes != "" {
			m["notes"] = e.Notes
		}
		if withTranscript {
			m["transcript"] = e.Transcript
		} else {
			m["transcript_bytes"] = len(e.Transcript)
		}
		out = append(out, m)
	}
	body := map[string]any{"count": len(out), "evidence": out, "revealed": withTranscript}
	if byProto, cerr := pg.ProtocolEvidence(taskID).CountByProto(r.Context()); cerr == nil {
		total := 0
		for _, n := range byProto {
			total += n
		}
		body["total"] = total
		if total > len(out) {
			body["truncated"] = true
		}
	}
	writeJSON(w, 200, body)
}

// getCampaignEvidenceKinds publishes the protocol list the database CHECK
// enforces, so the console filter cannot drift from it the way a hardcoded
// http/tcp/udp list did.
func (s *Server) getCampaignEvidenceKinds(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"kinds": db.ProtocolEvidenceKinds()})
}

// auditReveal records that an operator asked for sealed material. It logs who,
// which task and which kind — never the value itself.
func (s *Server) auditReveal(r *http.Request, taskID int64, what, detail string) {
	actor := "unknown"
	if p, ok := requestPrincipal(r); ok && p.Username != "" {
		actor = p.Username
	}
	log.Printf("[campaign] reveal actor=%s task=%d what=%s detail=%s ip=%s", actor, taskID, what, detail, clientIP(r, s.trustedProxies))
}
