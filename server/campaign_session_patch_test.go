package server

import (
	"context"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The session lifecycle PATCH is the only campaign write the console exposes. Its
// parameter rules are a pure function so they can be tested without a manager;
// the PG test below also covers the store-scoped 404 and update branches.

func TestParseCampaignSessionPatchAcceptsLifecycle(t *testing.T) {
	for _, status := range []string{"open", "closed", "lost", " CLOSED "} {
		body := []byte(`{"status":"` + status + `","notes":" host rebuilt "}`)
		got, code, msg := parseCampaignSessionPatch("12", body)
		if code != 0 {
			t.Errorf("status %q rejected: %d %s", status, code, msg)
			continue
		}
		if got.ID != 12 {
			t.Errorf("id = %d, want 12", got.ID)
		}
		wantStatus := strings.ToLower(strings.TrimSpace(status))
		if got.Status != wantStatus {
			t.Errorf("status = %q, want %q", got.Status, wantStatus)
		}
		if got.Notes != "host rebuilt" {
			t.Errorf("notes = %q", got.Notes)
		}
	}
}

// The 404 branch runs through the real handler and a real session store: a
// missing id and another task's id are both "not found", and an existing row is
// updated with its notes. The pure parser test above cannot prove the SQL scope.
func TestCampaignSessionStatusPatchPG(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	newTask := func(label string) *db.Task {
		t.Helper()
		task, err := d.CreateTask("campaign session patch "+label, "test", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.DeleteTaskCascade(task.ID, false, false) })
		return task
	}
	task := newTask("integration")
	other := newTask("other")

	m := &Manager{pg: d, tasks: map[string]*Task{}}
	id := strconv.FormatInt(task.ID, 10)
	m.tasks[id] = &Task{ID: id}
	m.active = id
	s := &Server{m: m, jwtKey: []byte("campaign-session-patch-test-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	patch := func(sessionID, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest("PATCH", "/api/campaign/sessions/"+sessionID, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := patch("999999999", `{"status":"closed"}`); rec.Code != 404 {
		t.Fatalf("missing session status = %d, body %s; want 404", rec.Code, rec.Body.String())
	}

	ctx := context.Background()
	session, err := d.Sessions(task.ID).Upsert(ctx, db.TaskSessionInput{
		Proto: "smb", Host: "10.0.0.5", Identity: `CORP\svc_backup`, Status: "open",
	})
	if err != nil {
		t.Fatal(err)
	}
	otherSession, err := d.Sessions(other.ID).Upsert(ctx, db.TaskSessionInput{
		Proto: "smb", Host: "10.0.0.6", Identity: `CORP\other`, Status: "open",
	})
	if err != nil {
		t.Fatal(err)
	}

	if rec := patch(strconv.FormatInt(otherSession.ID, 10), `{"status":"lost"}`); rec.Code != 404 {
		t.Fatalf("cross-task session status = %d, body %s; want 404", rec.Code, rec.Body.String())
	}

	rec := patch(strconv.FormatInt(session.ID, 10), `{"status":"closed","notes":"host rebuilt"}`)
	if rec.Code != 200 {
		t.Fatalf("valid patch status = %d, body %s; want 200", rec.Code, rec.Body.String())
	}
	got, err := d.Sessions(task.ID).Get(ctx, session.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "closed" || got.Notes != "host rebuilt" {
		t.Fatalf("session = status %q notes %q; want closed/rebuilt", got.Status, got.Notes)
	}
}

func TestParseCampaignSessionPatchRejectsBadInput(t *testing.T) {
	cases := []struct {
		name string
		id   string
		body string
		code int
	}{
		{"missing id", "", `{"status":"open"}`, 400},
		{"non numeric id", "abc", `{"status":"open"}`, 400},
		{"zero id", "0", `{"status":"open"}`, 400},
		{"negative id", "-3", `{"status":"open"}`, 400},
		{"bad json", "1", `{`, 400},
		{"empty status", "1", `{"status":""}`, 400},
		{"unknown status", "1", `{"status":"compromised"}`, 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, code, _ := parseCampaignSessionPatch(c.id, []byte(c.body))
			if code != c.code {
				t.Fatalf("code = %d, want %d", code, c.code)
			}
		})
	}
}
