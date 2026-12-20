package agent

import "testing"

func TestPortedSkillRoutingSmoke(t *testing.T) {
	metas := loadTestSkills(t)
	r := NewSkillRouter(metas)
	cases := []struct{ intent, want string }{
		{"audit this Java app for a Shiro authentication bypass", "java-auth-audit"},
		{"reproduce the 瑞数 sign parameter for this request", "js-reverse"},
		{"confirm boolean based SQL injection in the id parameter", "web-sqli"},
		{"test this URL for SSRF into the cloud metadata endpoint", "web-ssrf"},
		{"bypass this WAF with encoding tricks on the login form", "web-waf-bypass"},
	}
	for _, c := range cases {
		got := topSkillName(r.Rank(SkillQuery{IntentText: c.intent, Capabilities: fullTestCapabilities()}, 5))
		if got != c.want {
			t.Errorf("intent %q routed to %q, want %q", c.intent, got, c.want)
		}
	}
}
