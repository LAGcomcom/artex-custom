package server

import (
	"fmt"
	"net/http"
	"strings"
)

// Asset collections API. A collection is the explicit asset membership a data
// source (currently the FOFA sync) froze; a task can link one at creation
// (task_scope kind='collection') to widen its coverage denominator and
// test-asset list. It is coverage-only: the link is written with
// approved_by_operator=false, so it never widens the sandbox egress allowlist
// and reaching the assets still takes an explicit domain/IP scope approval.

// GET /api/collections — every collection, newest first, with member counts and
// the number of tasks linking it.
func (s *Server) listCollections(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cols, err := pg.ListCollections()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"collections": cols})
}

// DELETE /api/collections/{id}[?force=1] — delete a collection; members and the
// task_scope rows referencing it cascade, while the linked tasks keep the
// task_asset_links snapshot they froze at creation.
//
// A collection other tasks still link is refused with 409 unless the caller
// passes force=1: the delete drops those tasks' scope rows, so it must be a
// deliberate decision, not a click that looks like cleaning up a list.
func (s *Server) deleteCollection(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid collection id")
		return
	}
	c, err := pg.GetCollection(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if c == nil {
		writeErr(w, 404, "collection not found")
		return
	}
	force := strings.TrimSpace(r.URL.Query().Get("force"))
	forced := force == "1" || strings.EqualFold(force, "true")
	if c.TaskRefs > 0 && !forced {
		writeJSON(w, 409, map[string]any{
			"error":              fmt.Sprintf("collection %q is linked by %d task(s); deleting it removes their collection scope row. Confirm to delete anyway.", c.Name, c.TaskRefs),
			"task_refs":          c.TaskRefs,
			"needs_confirmation": true,
		})
		return
	}
	deleted, err := pg.DeleteCollection(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": deleted, "task_refs": c.TaskRefs})
}
