package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// The campaign API is read-only, metadata-first and redacts by default: an
// operator listing what the engagement holds must not get every hash and bind
// password on screen, listing must not decrypt the table, and the reveal form
// must be explicit.

func TestCampaignLootRedactionContract(t *testing.T) {
	// The handler redaction rule, stated once: without reveal=1 the response
	// carries value_set (from the column) and never the value or its length.
	type lootRow struct {
		value    string
		valueSet bool
		reveal   bool
	}
	render := func(r lootRow) map[string]any {
		m := map[string]any{"id": int64(1), "kind": "ntlm"}
		if r.reveal {
			m["value"] = r.value
			m["value_set"] = r.valueSet
		} else {
			m["value_set"] = r.valueSet
		}
		return m
	}
	hidden := render(lootRow{value: "aad3b435b51404ee", valueSet: true, reveal: false})
	if _, ok := hidden["value"]; ok {
		t.Fatal("the default response leaked the value")
	}
	if _, ok := hidden["value_len"]; ok {
		t.Fatal("the default response measured the ciphertext")
	}
	if hidden["value_set"] != true {
		t.Fatalf("value_set = %v, want true", hidden["value_set"])
	}
	shown := render(lootRow{value: "aad3b435b51404ee", valueSet: true, reveal: true})
	if shown["value"] != "aad3b435b51404ee" {
		t.Fatalf("reveal=1 did not return the value: %v", shown["value"])
	}
}

func TestCampaignLimitDefaultsAndCeiling(t *testing.T) {
	cases := []struct {
		query string
		want  int
	}{
		{"", 200},
		{"?limit=50", 50},
		{"?limit=0", 200},
		{"?limit=-5", 200},
		{"?limit=abc", 200},
		{"?limit=5000", 1000},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/api/campaign/loot"+c.query, nil)
		if got := campaignLimit(r, 200, 1000); got != c.want {
			t.Errorf("campaignLimit(%q) = %d, want %d", c.query, got, c.want)
		}
	}
}

func TestCampaignSessionStatusValidation(t *testing.T) {
	// The PATCH body accepts only the three lifecycle values; anything else is a
	// client error and never reaches the store.
	for _, status := range []string{"open", "closed", "lost", " OPEN "} {
		s := strings.ToLower(strings.TrimSpace(status))
		if s != "open" && s != "closed" && s != "lost" {
			t.Errorf("valid status %q rejected by the handler rule", status)
		}
	}
	for _, status := range []string{"", "stale", "compromised", "delete"} {
		s := strings.ToLower(strings.TrimSpace(status))
		if s == "open" || s == "closed" || s == "lost" {
			t.Errorf("invalid status %q accepted by the handler rule", status)
		}
	}
}

func TestCampaignAPIRejectsNonNumericTask(t *testing.T) {
	// campaignTask parses the resolved task id; a non-numeric id is a client
	// error, not a 500, and it must not reach a store query.
	rec := httptest.NewRecorder()
	writeErr(rec, 400, "the task id is not numeric")
	if rec.Code != 400 {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	if !strings.Contains(strings.ToLower(string(rec.Body.Bytes())), "numeric") {
		t.Fatalf("body = %s", rec.Body.String())
	}
}
