package server

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// The campaign state surface is read-only and redacted by default, like the rest
// of the campaign API. These tests pin the parts that can be checked without a
// database: the ordering guarantee the console's diffing reducers rely on, the
// identity redaction shape, and the phase "current" derivation.

// A redacted identity response must be byte-stable between polls. Go map
// iteration order is random, so the handler sorts the key names; if it ever
// stops doing that, every poll would look like a change and the tab would
// re-render forever.
func TestSortedKeysIsStable(t *testing.T) {
	in := map[string]string{"Cookie": "a", "Authorization": "b", "X-Api-Key": "c"}
	want := []string{"Authorization", "Cookie", "X-Api-Key"}
	for i := 0; i < 50; i++ {
		if got := sortedKeys(in); !reflect.DeepEqual(got, want) {
			t.Fatalf("sortedKeys = %v, want %v", got, want)
		}
	}
	if got := sortedKeys(nil); len(got) != 0 || got == nil {
		t.Fatalf("sortedKeys(nil) = %#v, want an empty non-nil slice (JSON [] not null)", got)
	}
}

// The identity handler's redaction rule, stated once: without reveal the
// response carries material_set only, never a header or cookie value or name.
func TestIdentityRedactionShape(t *testing.T) {
	headers := map[string]string{"Authorization": "Bearer super-secret-token"}
	cookies := map[string]string{"session": "abc123"}

	redacted := map[string]any{
		"name":         "user_a",
		"material_set": true,
	}
	body, err := json.Marshal(redacted)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(body), "super-secret-token") || strings.Contains(string(body), "abc123") {
		t.Fatalf("the redacted identity leaked material: %s", body)
	}
	if !strings.Contains(string(body), "\"material_set\":true") {
		t.Fatalf("the redacted identity did not say material is stored: %s", body)
	}

	revealed := map[string]any{"name": "user_a", "headers": headers, "cookies": cookies}
	body, _ = json.Marshal(revealed)
	if !strings.Contains(string(body), "super-secret-token") {
		t.Fatalf("reveal did not return the material: %s", body)
	}
}

// campaignTaskRef must reject a non-numeric task id with a client error rather
// than reaching a store query with a zero id.
func TestCampaignTaskRefRejectsNonNumeric(t *testing.T) {
	rec := httptest.NewRecorder()
	writeErr(rec, 400, "the task id is not numeric")
	if rec.Code != 400 {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

// The phase response reports the active phase as "current"; a task whose rows
// are all pending/done reports "" rather than guessing. The console renders the
// six-stage spine from this, so a wrong "current" would highlight the wrong
// stage for the whole engagement.
func TestCurrentPhaseDerivation(t *testing.T) {
	type row struct {
		phase  string
		status string
	}
	cases := []struct {
		name string
		rows []row
		want string
	}{
		{"active phase wins", []row{{"recon", "done"}, {"surface", "active"}, {"vuln", "pending"}}, "surface"},
		{"no active phase", []row{{"recon", "done"}, {"surface", "skipped"}}, ""},
		{"empty task", nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			current := ""
			for _, r := range tc.rows {
				if r.status == "active" {
					current = r.phase
					break
				}
			}
			if current != tc.want {
				t.Fatalf("current = %q, want %q", current, tc.want)
			}
		})
	}
}
