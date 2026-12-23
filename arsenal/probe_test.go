package arsenal

import (
	"strings"
	"testing"
)

func TestProbeURLJoinsTargetAndKeepsQuery(t *testing.T) {
	p := Probe{Path: "/nacos/v1/auth/users?pageNo=1&pageSize=9"}
	got, err := p.RequestURL("http://10.0.0.9:8848")
	if err != nil {
		t.Fatal(err)
	}
	if want := "http://10.0.0.9:8848/nacos/v1/auth/users?pageNo=1&pageSize=9"; got != want {
		t.Errorf("url = %q, want %q", got, want)
	}
	abs := Probe{Path: "https://other.example/x"}
	if got, _ := abs.RequestURL("http://ignored"); got != "https://other.example/x" {
		t.Errorf("absolute path = %q", got)
	}
}

func TestProbeJudgeRequiresEveryCondition(t *testing.T) {
	p := Probe{
		ExpectStatus:   []int{200},
		ExpectContains: []string{"propertySources"},
		ExpectAbsent:   []string{"Whitelabel Error Page"},
	}
	ok := p.Judge(200, `{"propertySources":[]}`)
	if !ok.OK {
		t.Fatalf("a matching body failed: %v", ok.Checks)
	}
	bad := p.Judge(200, "<html>Whitelabel Error Page</html>")
	if bad.OK {
		t.Fatal("a Whitelabel page passed")
	}
	joined := strings.Join(bad.Checks, " | ")
	if !strings.Contains(joined, "propertySources") || !strings.Contains(joined, "Whitelabel") {
		t.Errorf("checks do not name both failures: %v", bad.Checks)
	}
	if p.Judge(500, `{"propertySources":[]}`).OK {
		t.Error("500 passed a 200-only expectation")
	}
}

func TestProbeMissingAfterVars(t *testing.T) {
	p := Probe{Path: "/script", BasicAuth: &BasicAuth{User: "{{USER}}", Password: "{{PASSWORD}}"}}
	missing := p.ProbeMissing("http://x", map[string]string{"USER": "admin"})
	if len(missing) != 1 || missing[0] != "PASSWORD" {
		t.Fatalf("missing = %v, want [PASSWORD]", missing)
	}
	if m := p.ProbeMissing("http://x", map[string]string{"USER": "admin", "PASSWORD": "admin"}); len(m) != 0 {
		t.Fatalf("still missing %v", m)
	}
}

func TestProbeExtractVarsTakesFirstNonEmptyGroup(t *testing.T) {
	p := Probe{Extract: map[string]string{"upload_path": `(?:href="([^"]+)"|src='([^']+)')`}}
	got := p.ExtractVars(`<a href="/uploads/a.php">ok</a>`)
	if got["upload_path"] != "/uploads/a.php" {
		t.Fatalf("extract = %#v, want /uploads/a.php", got)
	}
	if p.ExtractVars("nothing here") != nil {
		t.Fatal("a non-matching body invented a variable")
	}
}

func TestEveryProbeInThePackLoadsAndValidates(t *testing.T) {
	ix, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	probes := 0
	for _, c := range ix.Chains() {
		for _, s := range c.Steps {
			if s.Probe == nil {
				continue
			}
			probes++
			if s.Probe.MethodName() == "" {
				t.Errorf("chain %s has a probe without a method", c.ID)
			}
		}
	}
	if probes < 6 {
		t.Errorf("only %d runnable probes in the pack; chain_run would be mostly manual", probes)
	}
}
func TestProbeTCPAddressDefaults(t *testing.T) {
	p := Probe{Protocol: "redis", DefaultPort: 6379, Commands: []string{"PING"}}
	if err := p.normalize(); err != nil {
		t.Fatal(err)
	}
	got, err := p.TCPAddress("10.0.0.9")
	if err != nil || got != "10.0.0.9:6379" {
		t.Fatalf("TCPAddress = %q, %v", got, err)
	}
	got, _ = p.TCPAddress("redis://10.0.0.9:6380")
	if got != "10.0.0.9:6380" {
		t.Fatalf("TCPAddress with scheme = %q", got)
	}
	override := Probe{Protocol: "mysql", DefaultPort: 3306, Query: "SELECT 1", User: "root", Address: "db.internal:3307"}
	if err := override.normalize(); err != nil {
		t.Fatal(err)
	}
	if got, _ := override.TCPAddress("ignored"); got != "db.internal:3307" {
		t.Fatalf("address override = %q", got)
	}
}

func TestNonHTTPProbeJudgeSkipsStatus(t *testing.T) {
	p := Probe{Protocol: "redis", Commands: []string{"PING"}, ExpectContains: []string{"PONG"}}
	if err := p.normalize(); err != nil {
		t.Fatal(err)
	}
	if v := p.Judge(0, "PONG"); !v.OK {
		t.Fatalf("redis PONG failed: %v", v.Checks)
	}
	if v := p.Judge(0, "NOAUTH"); v.OK {
		t.Fatal("an auth error passed a PONG expectation")
	}
}

func TestLocalProbeProtocolsNormalize(t *testing.T) {
	tests := []struct {
		name       string
		probe      Probe
		wantMethod string
	}{
		{
			name:       "command",
			probe:      Probe{Protocol: "command", Command: "tool", Args: []string{"--check"}, ExpectContains: []string{"ok"}},
			wantMethod: "COMMAND",
		},
		{
			name:       "artifact",
			probe:      Probe{Protocol: "artifact", Generator: "text", Path: "report.txt", Body: "content"},
			wantMethod: "ARTIFACT",
		},
		{
			name:       "browser",
			probe:      Probe{Protocol: "browser", Script: "console.log('ok')", ExpectContains: []string{"ok"}},
			wantMethod: "BROWSER",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.probe.normalize(); err != nil {
				t.Fatalf("normalize: %v", err)
			}
			if got := test.probe.MethodName(); got != test.wantMethod {
				t.Fatalf("method = %q, want %q", got, test.wantMethod)
			}
			if got := test.probe.Judge(0, "ok"); !got.OK {
				t.Fatalf("judge: %v", got.Checks)
			}
		})
	}
}

func TestLocalProbeProtocolsRequireTheirField(t *testing.T) {
	for _, test := range []struct {
		name  string
		probe Probe
	}{
		{"command", Probe{Protocol: "command"}},
		{"artifact", Probe{Protocol: "artifact"}},
		{"browser", Probe{Protocol: "browser"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := test.probe.normalize(); err == nil {
				t.Fatal("normalize accepted an incomplete local probe")
			}
		})
	}
}

func TestToolProbeNormalizesAndExpandsInputs(t *testing.T) {
	p := Probe{
		Protocol: "tool",
		Tool:     "jwt_forge",
		ToolInput: map[string]any{
			"token":  "{{TOKEN}}",
			"nested": map[string]any{"claim": "{{CLAIM}}"},
		},
		ExpectContains: []string{"ok"},
	}
	if err := p.normalize(); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if got := p.MethodName(); got != "TOOL" {
		t.Fatalf("method = %q", got)
	}
	missing := p.ProbeMissing("https://target.test", map[string]string{"TOKEN": "abc", "CLAIM": "admin"})
	if len(missing) != 0 {
		t.Fatalf("missing = %v", missing)
	}
	missing = p.ProbeMissing("https://target.test", map[string]string{"TOKEN": "abc"})
	if len(missing) != 1 || missing[0] != "CLAIM" {
		t.Fatalf("missing = %v", missing)
	}
	if got := p.Judge(0, `{"ok":true}`); !got.OK {
		t.Fatalf("judge = %v", got.Checks)
	}
}

func TestToolProbeRequiresToolName(t *testing.T) {
	p := Probe{Protocol: "tool"}
	if err := p.normalize(); err == nil {
		t.Fatal("normalize accepted a tool probe without a tool name")
	}
}
