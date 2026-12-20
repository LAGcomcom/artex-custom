package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The HTML deliverable is rendered from the Markdown, so everything the
// Markdown says the page says too. These tests pin the properties a client
// deliverable needs: complete content, self-contained, and a stable document.

func TestHTMLCarriesTheWholeReport(t *testing.T) {
	long := "## Overview\n\n" + strings.Repeat("evidence line\n\n", 1200) + "TAIL-MARKER\n"
	rows := map[int64]db.FindingQuality{
		1: {FindingMeta: db.FindingMeta{ID: 1}, PoeLevel: 3, VerificationStatus: db.VerificationVerified, Report: long},
	}
	in := Input{
		Title: "Acme web assessment", Goal: "prove the checkout bypass",
		GeneratedAt: time.Unix(1700000000, 0),
		AssetCounts: map[string]int{"subdomain": 3},
		Findings:    []*db.Node{reportNode(1, "critical", "checkout bypass")},
		Quality:     rows,
	}
	out := HTML(in)

	for _, want := range []string{
		"<!doctype html>",
		"<title>Acme web assessment — Penetration Test Report</title>",
		"checkout bypass",
		"Appendix A",
		"TAIL-MARKER", // nothing is truncated on the way to HTML either
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML is missing %q", want)
		}
	}
	if strings.Contains(out, "_Detailed report truncated") {
		t.Errorf("the HTML deliverable announces truncation")
	}
}

// A page that references anything external breaks the moment it leaves the
// machine it was generated on. The deliverable must be one file.
func TestHTMLIsSelfContained(t *testing.T) {
	out := HTML(Input{Title: "t", GeneratedAt: time.Unix(0, 0), Findings: []*db.Node{reportNode(1, "low", "x")}})
	for _, forbidden := range []string{"<script", "<link", "src=\"http", "@import"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("HTML references external content: %q", forbidden)
		}
	}
	if !strings.Contains(out, "<style>") {
		t.Errorf("HTML has no inline style block")
	}
}

// Markdown tables become real tables, and fenced PoC blocks keep their bytes.
func TestHTMLRendersMarkdownStructure(t *testing.T) {
	in := Input{
		Title: "t", GeneratedAt: time.Unix(0, 0),
		Findings: []*db.Node{reportNode(1, "high", "sqli")},
		Quality: map[int64]db.FindingQuality{
			1: {FindingMeta: db.FindingMeta{ID: 1}, Report: "| a | b |\n| --- | --- |\n| 1 | 2 |\n\n```http\nGET /?id=1' HTTP/1.1\n```\n"},
		},
	}
	out := HTML(in)
	if !strings.Contains(out, "<table>") || !strings.Contains(out, "<th>a</th>") {
		t.Errorf("a Markdown table did not become a table")
	}
	if !strings.Contains(out, "GET /?id=1&#39; HTTP/1.1") && !strings.Contains(out, "GET /?id=1' HTTP/1.1") {
		t.Errorf("the PoC fence did not survive rendering")
	}
}

// The title is the task's own text and lands in an HTML attribute-ish context:
// it must be escaped, never interpolated raw.
func TestHTMLEscapesTheTitle(t *testing.T) {
	out := HTML(Input{Title: "<script>alert(1)</script>", GeneratedAt: time.Unix(0, 0)})
	if strings.Contains(out, "<title><script>") {
		t.Errorf("the title was not escaped")
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Errorf("expected the escaped title in the page")
	}
}

// The page language follows the report, not a hardcoded en: a Chinese report
// must be labelled zh-CN so the browser and screen readers pick the right rules.
func TestHTMLLangFollowsReportLanguage(t *testing.T) {
	if got := documentLang("This is an English report body."); got != "en" {
		t.Fatalf("english body detected as %q", got)
	}
	if got := documentLang("这是一份中文渗透测试报告。"); got != "zh-CN" {
		t.Fatalf("chinese body detected as %q", got)
	}
	zh := strings.Repeat("这是中文报告正文，包含证据与复现步骤。", 300)
	in := Input{
		Title:       "验收报告",
		GeneratedAt: time.Unix(1700000000, 0),
		Findings:    []*db.Node{reportNode(1, "high", "越权读取")},
		Quality:     map[int64]db.FindingQuality{1: {FindingMeta: db.FindingMeta{ID: 1}, Report: zh}},
	}
	out := HTML(in)
	if !strings.Contains(out, `<html lang="zh-CN">`) {
		t.Errorf("chinese report is not labelled zh-CN")
	}
	// 300 CJK lines are over the old 8 KiB byte budget but under the rune budget:
	// the body must stay in the findings section, not be pushed to the appendix.
	if strings.Contains(out, "Appendix A") {
		t.Errorf("a chinese body inside the rune budget was moved to the appendix")
	}
	if !strings.Contains(out, "这是中文报告正文") {
		t.Errorf("the chinese body is missing from the page")
	}
}

// Target content lands in a finding when the agent quotes it. It is text in the
// deliverable, never markup: <script> in a finding must not execute when the
// operator opens the report.
func TestHTMLNeverEmitsRawFindingHTML(t *testing.T) {
	body := "## Reproduction\n\n<script>alert(1)</script>\n\n<img src=x onerror=alert(2)>\n"
	in := Input{
		Title:       "payload quotes",
		GeneratedAt: time.Unix(1700000000, 0),
		Findings:    []*db.Node{reportNode(1, "high", "stored xss")},
		Quality:     map[int64]db.FindingQuality{1: {FindingMeta: db.FindingMeta{ID: 1}, Report: body}},
	}
	out := HTML(in)
	for _, forbidden := range []string{"<script>alert(1)", "<img src=x onerror="} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("the deliverable emitted raw finding HTML %q", forbidden)
		}
	}
	// The sanitizer removes the active element and its handler; the surrounding
	// evidence (the heading and the rest of the body) is what the report keeps.
	if !strings.Contains(out, "Reproduction") {
		t.Errorf("the sanitizer removed the surrounding report text")
	}
	if strings.Contains(out, "alert(1)") {
		t.Errorf("the script body survived the sanitizer")
	}
}

