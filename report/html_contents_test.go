package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The HTML deliverable carries a contents block built from the document's own
// headings, so a long report is navigable offline. The anchors must be the ids
// the renderer actually emits: a contents list that links nowhere is worse than
// no contents list.
func TestHTMLContentsLinksToRealAnchors(t *testing.T) {
	rows := map[int64]db.FindingQuality{
		1: {FindingMeta: db.FindingMeta{ID: 1}, PoeLevel: 3, VerificationStatus: db.VerificationVerified},
		2: {FindingMeta: db.FindingMeta{ID: 2}, PoeLevel: 1, VerificationStatus: db.VerificationUnverified},
	}
	in := Input{
		Title: "t", Goal: "g", GeneratedAt: time.Unix(0, 0),
		AssetCounts: map[string]int{"subdomain": 1},
		Findings:    []*db.Node{reportNode(1, "high", "first"), reportNode(2, "low", "second")},
		Quality:     rows,
	}
	out := HTML(in)

	if !strings.Contains(out, "<nav class=\"contents\">") {
		t.Fatalf("no contents block in a multi-section report")
	}
	// Every href="#id" in the contents must exist as an id in the document body.
	for _, frag := range strings.Split(out, "href=\"#")[1:] {
		id := frag[:strings.Index(frag, "\"")]
		if !strings.Contains(out, "id=\""+id+"\"") {
			t.Errorf("contents links to #%s but no element carries that id", id)
		}
	}
	// The document title is not a contents entry: linking a document to itself is noise.
	nav := out[strings.Index(out, "<nav class=\"contents\">"):]
	nav = nav[:strings.Index(nav, "</nav>")]
	if strings.Contains(nav, "Penetration Test Report") {
		t.Errorf("the h1 title leaked into the contents:\n%s", nav)
	}
}

// A short report has nothing to navigate: no contents block at all.
func TestHTMLOmitsContentsWhenShort(t *testing.T) {
	out := HTML(Input{Title: "t", GeneratedAt: time.Unix(0, 0)})
	if strings.Contains(out, "nav class=\"contents\"") {
		t.Errorf("a one-section report grew a contents block")
	}
}
