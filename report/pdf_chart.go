package report

// The PDF's opening chart: a risk score per day, built from the same confirmed
// findings the report lists. It is a shape, not a metric to defend in court:
// the weights are printed in the title so a reader can re-derive every bar.

import (
	"fmt"
	"sort"
	"strings"
)

// riskWeight is the weight one confirmed finding contributes to its day.
func riskWeight(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 10
	case "high":
		return 5
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// riskChart buckets the report's confirmed findings by the day they were
// confirmed and sums their severity weights. A day with one critical outranks a
// day with three lows, which is the point of a risk trend rather than a count.
func riskChart(in Input) *pdfChartSpec {
	fs, _ := collectFindings(in)
	const title = "Risk score by day (critical 10 / high 5 / medium 2 / low 1)"
	if len(fs) == 0 {
		return &pdfChartSpec{Title: title}
	}
	type bucket struct {
		score int
		count int
	}
	buckets := map[string]*bucket{}
	var dates []string
	for _, f := range fs {
		date := "unknown"
		if !f.At.IsZero() {
			date = f.At.Local().Format("2006-01-02")
		}
		b, ok := buckets[date]
		if !ok {
			b = &bucket{}
			buckets[date] = b
			dates = append(dates, date)
		}
		b.score += riskWeight(f.Severity)
		b.count++
	}
	sort.Strings(dates)
	if len(dates) > 12 {
		dates = dates[len(dates)-12:]
	}
	bars := make([]pdfBar, 0, len(dates))
	for _, d := range dates {
		bars = append(bars, pdfBar{Label: d, Value: buckets[d].score})
	}
	return &pdfChartSpec{
		Title: fmt.Sprintf("Risk score by day — %d confirmed findings (critical 10 / high 5 / medium 2 / low 1)", len(fs)),
		Bars:  bars,
	}
}
