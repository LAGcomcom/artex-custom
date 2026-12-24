package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func newTestSession(t *testing.T, items *[]watchFinding) (*agentSession, *[]map[string]any) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/findings" {
			_ = json.NewEncoder(w).Encode(watchResp{Items: *items, Total: len(*items)})
			return
		}
		w.WriteHeader(404)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	t.Setenv("ARTX_AGENT_TOKEN", "tok")
	t.Setenv("AppData", t.TempDir())
	var events []map[string]any
	a := &agentSession{
		cfg:     config{PanelPort: port, Home: t.TempDir()},
		emit:    func(evs []map[string]any) { events = append(events, evs...) },
		logf:    func(src, lv, msg string) {},
		watchOn: func() bool { return false },
		wake:    make(chan struct{}, 1),
		seen:    map[string]bool{}, seenCombo: map[string]bool{},
	}
	return a, &events
}

func alertTexts(events []map[string]any) []string {
	var out []string
	for _, ev := range events {
		if ev["t"] == "alert" {
			out = append(out, ev["title"].(string)+" || "+ev["text"].(string))
		}
	}
	return out
}

func TestWatchAlertHighAndCombo(t *testing.T) {
	items := []watchFinding{{ID: "1", Name: "old", Severity: "medium", Status: "pending", TaskID: "5", VulnClass: "xss"}}
	a, events := newTestSession(t, &items)
	a.pollFindings()
	a.flush()
	if len(*events) != 0 {
		t.Fatalf("baseline should not alert, got %v", *events)
	}
	items = append(items, watchFinding{ID: "2", Name: "SQLi", Severity: "high", Status: "pending", TaskID: "5", VulnClass: "sqli"})
	a.pollFindings()
	a.flush()
	texts := alertTexts(*events)
	if len(texts) != 1 {
		t.Fatalf("want 1 alert event, got %d: %v", len(texts), texts)
	}
	if !strings.HasPrefix(texts[0], "新增 1 个高危漏洞") || !strings.Contains(texts[0], "组合作战线索") || !strings.Contains(texts[0], "sqli、xss") {
		t.Fatalf("alert content wrong: %s", texts[0])
	}
	before := len(*events)
	a.pollFindings()
	a.flush()
	if len(*events) != before {
		t.Fatalf("repeat poll should not re-alert")
	}
}

func TestWatchAlertComboOnly(t *testing.T) {
	items := []watchFinding{{ID: "10", Name: "SQLi", Severity: "high", Status: "pending", TaskID: "9", VulnClass: "sqli"}}
	a, events := newTestSession(t, &items)
	a.pollFindings()
	a.flush()
	if len(*events) != 0 {
		t.Fatalf("baseline should not alert")
	}
	items = append(items, watchFinding{ID: "11", Name: "IDOR", Severity: "medium", Status: "pending", TaskID: "9", VulnClass: "idor"})
	a.pollFindings()
	a.flush()
	texts := alertTexts(*events)
	if len(texts) != 1 {
		t.Fatalf("want 1 alert event, got %d: %v", len(texts), texts)
	}
	if !strings.HasPrefix(texts[0], "发现组合利用候选") || !strings.Contains(texts[0], "idor、sqli") {
		t.Fatalf("combo alert content wrong: %s", texts[0])
	}
}

func TestWatchAlertBaselineComboNoAlert(t *testing.T) {
	items := []watchFinding{
		{ID: "20", Name: "SQLi", Severity: "high", Status: "pending", TaskID: "7", VulnClass: "sqli"},
		{ID: "21", Name: "XSS", Severity: "medium", Status: "pending", TaskID: "7", VulnClass: "xss"},
	}
	a, events := newTestSession(t, &items)
	a.pollFindings()
	a.flush()
	a.pollFindings()
	a.flush()
	if len(*events) != 0 {
		t.Fatalf("pre-existing combo must not alert: %v", *events)
	}
	items = append(items, watchFinding{ID: "22", Name: "LFI", Severity: "high", Status: "pending", TaskID: "7", VulnClass: "lfi"})
	a.pollFindings()
	a.flush()
	texts := alertTexts(*events)
	if len(texts) != 1 || !strings.Contains(texts[0], "lfi、sqli、xss") {
		t.Fatalf("new class should trigger new combo alert: %v", texts)
	}
}
