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
