package report

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func findingAt(id int64, severity string, at time.Time) *db.Node {
	payload := []byte(fmt.Sprintf("{\"name\":\"F-%d\",\"severity\":\"%s\",\"summary\":\"x\"}", id, severity))
	return &db.Node{ID: id, CreatedAt: at, Payload: payload}
}

func TestRiskChartWeightsSeveritiesByDay(t *testing.T) {
	day1 := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	day2 := time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)
	in := Input{Findings: []*db.Node{
		findingAt(1, "critical", day1),
		findingAt(2, "low", day2),
		findingAt(3, "medium", day2),
	}}
	c := riskChart(in)
	if len(c.Bars) != 2 {
		t.Fatalf("bars = %+v, want two days", c.Bars)
	}
	if c.Bars[0].Label != "2026-01-01" || c.Bars[0].Value != 10 {
		t.Errorf("day 1 = %+v, want 10", c.Bars[0])
	}
	if c.Bars[1].Value != 3 {
		t.Errorf("day 2 = %+v, want low+medium = 3", c.Bars[1])
	}
	if !strings.Contains(c.Title, "3 confirmed findings") {
		t.Errorf("title does not state the count: %q", c.Title)
	}
}

func TestContentsParasUseHeadingPagesAndSkipTheTitle(t *testing.T) {
	marks := []pdfHeadingMark{
		{level: 1, text: "Report title", page: 1},
		{level: 2, text: "Summary", page: 1},
		{level: 3, text: "Finding A", page: 2},
		{level: 2, text: "Findings", page: 2},
	}
	paras := pdfContentsParas(marks, 1)
	var b strings.Builder
	for _, p := range paras {
		b.WriteString(p.text + "\n")
	}
	text := b.String()
	if strings.Contains(text, "Report title") {
		t.Errorf("contents lists the report title:\n%s", text)
	}
	if !strings.Contains(text, "Summary  ......  2") || !strings.Contains(text, "Findings  ......  3") {
		t.Errorf("contents page numbers do not include the contents page itself:\n%s", text)
	}
	if !strings.Contains(text, "Finding A  ......  3") {
		t.Errorf("contents left out a level-3 heading:\n%s", text)
	}
}

func TestLayoutRecordsThePageEachHeadingLandsOn(t *testing.T) {
	useSynthFont(t)
	face, err := pdfReportFace()
	if err != nil {
		t.Fatal(err)
	}
	l := newPDFLayout(face)
	for i := 0; i < 120; i++ {
		l.block(para{style: "Bullet", text: "a line that fills the page so the next heading moves to page two"})
	}
	l.block(para{style: "Heading2", text: "Late section"})
	l.flushPage()
	if len(l.marks) != 1 {
		t.Fatalf("marks = %+v", l.marks)
	}
	if l.marks[0].page < 2 {
		t.Errorf("heading page = %d, want 2 or later", l.marks[0].page)
	}
}

// TestWriteSamplePDF writes a sample deliverable when ARTEX_REPORT_PDF_SAMPLE is
// set, so a reviewer can open the chart and contents pages in a real viewer.
func TestWriteSamplePDF(t *testing.T) {
	out := os.Getenv("ARTEX_REPORT_PDF_SAMPLE")
	if out == "" {
		t.Skip("set ARTEX_REPORT_PDF_SAMPLE to write a sample PDF")
	}
	d1 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	d2 := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
	d3 := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	long := "## Overview\n\n" + strings.Repeat("Reproduction detail line.\n\n", 260) + "END-OF-SAMPLE\n"
	in := Input{
		Title:       "Acme web assessment",
		Goal:        "prove the checkout authorization bypass",
		GeneratedAt: time.Now(),
		AssetCounts: map[string]int{"root_domain": 1, "subdomain": 4, "endpoint": 37},
		Findings: []*db.Node{
			findingAt(1, "critical", d1),
			findingAt(2, "high", d2),
			findingAt(3, "medium", d3),
			findingAt(4, "low", d3),
		},
		Quality: map[int64]db.FindingQuality{
			1: {FindingMeta: db.FindingMeta{ID: 1}, PoeLevel: 3, VerificationStatus: db.VerificationVerified, Report: long},
		},
	}
	pdf, err := PDF(in)
	if err != nil {
		t.Fatalf("PDF: %v", err)
	}
	if len(pdf) < 4096 {
		t.Fatalf("sample is suspiciously small: %d bytes", len(pdf))
	}
	if err := os.WriteFile(out, pdf, 0o644); err != nil {
		t.Fatalf("write sample: %v", err)
	}
	t.Logf("wrote %s (%d bytes)", out, len(pdf))
}

func TestPDFWithAChartDrawsBars(t *testing.T) {
	useSynthFont(t)
	in := Input{
		Title:       "Chart report",
		GeneratedAt: time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC),
		Findings: []*db.Node{
			findingAt(1, "critical", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
			findingAt(2, "high", time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)),
		},
	}
	pdf, err := PDF(in)
	if err != nil {
		t.Fatal(err)
	}
	objs := pdfObjects(t, pdf)
	bars := 0
	for _, body := range objs {
		if !bytes.Contains(body, []byte("stream\n")) {
			continue
		}
		content := string(inflateStream(t, body))
		bars += strings.Count(content, " re f Q")
	}
	if bars < 2 {
		t.Fatalf("page content has %d filled rectangles, want at least one per bar", bars)
	}
}
