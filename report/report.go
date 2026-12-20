// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	Coverage    *db.CoverageLedger // nil when the task's coverage feature is off

	// Quality carries the standalone findings-row data (poe level, verification
	// state, the two attestations, both evidence versions and the reporter-written
	// body) keyed by finding node id, from the report's single quality lookup. The
	// exploration node payload has none of it; without this map every finding would
	// render as an unqualified claim.
	//
	// Three states, deliberately distinct: an empty but non-nil map means the task
	// has no standalone rows (nothing was assessed); a nil map means the lookup
	// failed, which says nothing about the findings themselves; an entry means the
	// row exists. Collapsing failure into absence would turn a database error into a
	// statement about the finding.
	Quality map[int64]db.FindingQuality

	// Campaign is the engagement's execution state (loot, footholds, pivots,
	// access-control coverage). Nil when the task never reached the campaign
	// layer, which keeps a pure-web report byte-identical to before.
	Campaign *Campaign
}

// reportMaxGaps caps the coverage gap list of the report; the rest is counted.
const reportMaxGaps = 200

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
	Status    string    // triage label mirrored onto the node ("" when never triaged)
	At        time.Time // when the finding was confirmed; the risk chart buckets on it
	Q         Quality   // proof-strength fields grafted from the standalone row
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Status    string `json:"status"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity, Summary: p.Summary, PoC: p.Evidence.PoC, Status: p.Status, At: n.CreatedAt}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

// severityRank orders a severity for the report and the exports: critical
// first, then high, medium and low. Anything else (empty, "info", a free-text
// label the model wrote) goes after low, as the findings list orders it in SQL.
func severityRank(s string) int {
	if r, ok := sevRank[strings.ToLower(strings.TrimSpace(s))]; ok {
		return r
	}
	return len(sevRank)
}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration Test Report — %s\n\n", nz(in.Title, "Unnamed task"))
	fmt.Fprintf(&b, "- **Task goal**: %s\n", nz(in.Goal, "(unspecified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	fs, excluded := collectFindings(in)

	// summary
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "- Confirmed findings: **%d**\n", len(fs))
	if excluded > 0 {
		fmt.Fprintf(&b, "- Left out after triage (false positive, duplicate or ignored): %d\n", excluded)
	}
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	// A body too long for the main body moves to the appendix instead of being cut:
	// the finding keeps a pointer, the appendix keeps every byte.
	appendix := make([]appendixEntry, 0, 4)
	if len(fs) == 0 {
		b.WriteString("_No vulnerabilities confirmed this time._\n\n")
	} else {
		for i, f := range fs { // already ordered by severity in collectFindings
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Uncategorized")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			b.WriteString(qualityBullets(f.Q, true)) // honest proof strength, including its gaps
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / Evidence:**\n\n%s\n", fencedBlock(f.PoC))
			}
			b.WriteString(qualityNarrative(f.Q)) // why it holds / what failed, only when written
			// The same warning, from the same helper, that the findings export prints: a
			// report written against older evidence is stale on both surfaces or on neither.
			b.WriteString(staleReportNotice(f.Q.ReportStale()))
			if reportGoesToAppendix(f.Q.Report) {
				label := appendixLabel(len(appendix) + 1)
				appendix = append(appendix, appendixEntry{label: label, finding: i + 1, title: nz(f.Name, nz(f.VulnClass, "Uncategorized")), body: appendixReport(f.Q.Report)})
				fmt.Fprintf(&b, "**Detailed report:** see Appendix %s.\n\n", label)
				continue
			}
			b.WriteString(detailedReport(f.Q.Report, "**Detailed report:**"))
		}
	}

	writeCampaign(&b, in.Campaign)

	if c := in.Coverage; c != nil {
		fmt.Fprintf(&b, "## Coverage gaps\n\n")
		if c.Completeness != nil {
			fmt.Fprintf(&b, "- **Completeness**: %s. %s\n", c.Completeness.State, c.Completeness.Caveat)
		}
		fmt.Fprintf(&b, "- Ledger entries: %d, open gaps: %d\n", len(c.Entries), len(c.Gaps))
		for i, g := range c.Gaps {
			if i == reportMaxGaps {
				fmt.Fprintf(&b, "- and %d more (see the coverage API)\n", len(c.Gaps)-reportMaxGaps)
				break
			}
			fmt.Fprintf(&b, "- %s\n", g)
		}
		b.WriteString("\n")
	}

	writeAppendix(&b, appendix)

	return b.String()
}

// collectFindings parses the task's finding nodes and drops the ones triage has
// ruled out (false positive, duplicate, ignored) — the same rule findings_total
// and goal proof use, so the deliverable neither counts nor lists them.
func collectFindings(in Input) ([]findingView, int) {
	fs := make([]findingView, 0, len(in.Findings))
	excluded := 0
	for _, n := range in.Findings {
		v := parseFinding(n)
		v.Q = qualityFromRows(n.ID, in.Quality)
		status := v.Status
		// getReport reads the standalone rows after the nodes. A triage edit
		// between those reads leaves the node snapshot's status out of date.
		if row, ok := in.Quality[n.ID]; ok && strings.TrimSpace(row.Status) != "" {
			status = row.Status
		}
		if db.FindingStatusInvalidatesGoal(status) {
			excluded++
			continue
		}
		fs = append(fs, v)
	}
	sort.SliceStable(fs, func(i, j int) bool { return severityRank(fs[i].Severity) < severityRank(fs[j].Severity) })
	return fs, excluded
}

// appendixEntry is one finding whose detailed report was moved to the appendix
// because it did not fit the inline budget.
type appendixEntry struct {
	label   string
	finding int
	title   string
	body    string
}

// appendixLabel renders 1 → "A", 26 → "Z", 27 → "AA". Appendix letters keep the
// cross-reference short enough to sit inside a sentence.
func appendixLabel(n int) string {
	if n <= 0 {
		return "A"
	}
	out := ""
	for n > 0 {
		n--
		out = string(rune('A'+n%26)) + out
		n /= 26
	}
	return out
}

// writeAppendix renders the appendix section. Nothing is written when no body
// needed one, so a report whose findings all fit stays byte-identical.
func writeAppendix(b *strings.Builder, entries []appendixEntry) {
	if len(entries) == 0 {
		return
	}
	b.WriteString("## Appendix A — full detailed reports\n\n")
	b.WriteString("The reports below exceeded the space available in the findings section and are reproduced here in full, unedited.\n\n")
	for _, e := range entries {
		fmt.Fprintf(b, "### A-%s. Finding %d — %s\n\n", e.label, e.finding, e.title)
		b.WriteString(e.body)
		b.WriteString("\n\n")
	}
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
