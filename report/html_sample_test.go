package report

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestWriteSampleHTML is a manual aid: it writes a sample deliverable to
// $ARTEX_REPORT_SAMPLE when that variable is set, so the page can be opened in a
// browser during review. It asserts only that the file is non-trivial.
func TestWriteSampleHTML(t *testing.T) {
	out := os.Getenv("ARTEX_REPORT_SAMPLE")
	if out == "" {
		t.Skip("set ARTEX_REPORT_SAMPLE to write a sample report")
	}
	long := "## Overview\n\nThe checkout endpoint trusts a client-supplied role header.\n\n" +
		strings.Repeat("Reproduction detail line.\n\n", 400) + "END-OF-REPORT-MARKER\n"
	rows := map[int64]db.FindingQuality{
		1: {FindingMeta: db.FindingMeta{ID: 1}, PoeLevel: 3, VerificationStatus: db.VerificationVerified, Report: long},
		2: {FindingMeta: db.FindingMeta{ID: 2}, PoeLevel: 2, VerificationStatus: db.VerificationUnverified, Report: "## Overview\n\nShort body."},
	}
	in := Input{
		Title: "Acme web assessment", Goal: "prove the checkout authorization bypass",
		GeneratedAt: time.Now(), AssetCounts: map[string]int{"root_domain": 1, "subdomain": 4, "endpoint": 37},
		Findings: []*db.Node{reportNode(1, "critical", "checkout authorization bypass"), reportNode(2, "medium", "verbose error page")},
		Quality:  rows,
		Campaign: &Campaign{
			LootByKind: map[string]int{"cookie": 2, "api_key": 1},
			Loot:       []LootLine{{Kind: "cookie", Host: "app.example.com", Username: "user_a", UsableFor: "session replay"}},
			Sessions:   []SessionLine{{Proto: "https", Host: "app.example.com", Port: 443, Identity: "user_a", Privilege: "user", Status: "open"}},
			Authz:      &AuthzCoverage{Total: 12, URLs: 4, Identities: 3, ByVerdict: map[string]int{"allowed": 8, "different": 3, "denied": 1}},
		},
	}
	html := HTML(in)
	if len(html) < 4096 {
		t.Fatalf("sample report is suspiciously small: %d bytes", len(html))
	}
	if !strings.Contains(html, "END-OF-REPORT-MARKER") {
		t.Fatalf("the sample lost the end of the long report")
	}
	if err := os.WriteFile(out, []byte(html), 0o644); err != nil {
		t.Fatalf("write sample: %v", err)
	}
	t.Logf("wrote %s (%d bytes)", out, len(html))
}
