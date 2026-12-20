package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func loadTestSkills(t *testing.T) []SkillMeta {
	t.Helper()
	root := filepath.Join("..", "skills")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Skipf("skills dir unavailable: %v", err)
	}
	var metas []SkillMeta
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		m, err := LoadSkillMetaFile(filepath.Join(root, e.Name()))
		if err != nil {
			continue
		}
		metas = append(metas, m)
	}
	if len(metas) < 10 {
		t.Fatalf("expected the shipped skills to load, got %d", len(metas))
	}
	return metas
}

// fullTestCapabilities simulates a fully equipped worker so routing tests test
// ranking, not capability filtering.
func fullTestCapabilities() *CapabilityView {
	cmds := []string{"bash", "sh", "curl", "wget", "git", "python3", "jq", "openssl", "nc", "ncat", "nmap", "sshpass", "ssh", "proxychains4", "httpx", "nuclei", "ffuf", "subfinder", "katana", "dnsx", "naabu", "sqlmap", "nikto", "whatweb", "wafw00f", "dalfox", "node", "npm", "tmux", "file", "perl", "dig", "unzip"}
	paths := []string{"/app/skills", "/app/skills/api-recon/scripts/harvest_static.py", "/app/skills/api-recon/scripts/runtime_harvest.js", "/app/skills/api-recon/wordlists/api.txt", "/app/skills/js-reverse/scripts/js-automation", "/opt/wordlists", "/opt/wordlists/api.txt", "/opt/nuclei-templates", "/workspace"}
	m := map[string]bool{}
	for _, c := range cmds {
		m[c] = true
	}
	p := map[string]bool{}
	for _, x := range paths {
		p[x] = true
	}
	return &CapabilityView{Known: true, Commands: m, Paths: p, MCPs: map[string]bool{"java-decompile-mcp": true}}
}

func topSkillName(matches []SkillMatch) string {
	if len(matches) == 0 {
		return ""
	}
	return matches[0].Meta.Name
}

func TestSkillRouterRoutesWebClasses(t *testing.T) {
	r := NewSkillRouter(loadTestSkills(t))
	cases := []struct {
		intent string
		want   string
	}{
		{"Test the /api/users/{id} endpoint for BOLA and IDOR with a second account", "web-idor"},
		{"Confirm SQL injection in the sort parameter, boolean and time based", "web-sqli"},
		{"Stored XSS in the profile bio field", "web-xss"},
		{"SSRF through the image fetch URL parameter", "web-ssrf"},
		{"Path traversal file upload bypass with a double extension", "web-file-upload"},
		{"Pivot into the internal network with an SSH SOCKS tunnel", "pivot-tunnel"},
		{"Bypass the WAF with a double-encoded union select payload", "web-waf-bypass"},
		{"Exploit a Java deserialization gadget in the session cookie", "web-deserialization"},
	}
	for _, c := range cases {
		got := topSkillName(r.Rank(SkillQuery{IntentText: c.intent, Capabilities: fullTestCapabilities()}, 3))
		if got != c.want {
			t.Errorf("intent %q routed to %q, want %q", c.intent, got, c.want)
		}
	}
}

func TestSkillRouterNoMatchReturnsEmpty(t *testing.T) {
	r := NewSkillRouter(loadTestSkills(t))
	if got := r.Rank(SkillQuery{IntentText: "order pizza with extra cheese"}, 3); len(got) != 0 {
		t.Fatalf("expected no match, got %v", got)
	}
}

func TestSkillRouterPhaseFilter(t *testing.T) {
	metas := []SkillMeta{
		{Name: "recon-only", Description: "subdomain enumeration", Phase: []string{"recon"}},
		{Name: "exploit-only", Description: "subdomain enumeration exploit", Phase: []string{"exploit"}},
	}
	r := NewSkillRouter(metas)
	got := r.Rank(SkillQuery{Phase: "recon", IntentText: "subdomain enumeration"}, 5)
	if len(got) != 1 || got[0].Meta.Name != "recon-only" {
		t.Fatalf("phase filter failed: %+v", got)
	}
}

func TestSkillRouterRequiresTools(t *testing.T) {
	metas := []SkillMeta{
		{Name: "needs-sqlmap", Description: "sql injection", RequiresTools: []string{"sqlmap"}},
		{Name: "plain", Description: "sql injection manual"},
	}
	r := NewSkillRouter(metas)
	got := r.Rank(SkillQuery{IntentText: "sql injection", Available: map[string]bool{"curl": true}}, 5)
	for _, m := range got {
		if m.Meta.Name == "needs-sqlmap" {
			t.Fatalf("skill requiring an unavailable tool was returned")
		}
	}
}

func TestRenderSkillBlockContainsBody(t *testing.T) {
	r := NewSkillRouter(loadTestSkills(t))
	block := r.BlockForIntent(SkillQuery{IntentText: "confirm SQL injection boolean based", Capabilities: fullTestCapabilities()})
	if !strings.Contains(block, "SQL Injection") && !strings.Contains(block, "sql") {
		t.Fatalf("block missing skill body: %s", block[:min(200, len(block))])
	}
	if !strings.Contains(block, "[End skill block]") {
		t.Fatalf("block not terminated")
	}
}

func TestClipSkillBodyKeepsByteCapAndValidUTF8(t *testing.T) {
	body := strings.Repeat("攻", skillRouterMaxBodyBytes) // 3 bytes per rune
	got := clipSkillBody(body)
	if len(got) > skillRouterMaxBodyBytes {
		t.Fatalf("clipSkillBody returned %d bytes, cap %d", len(got), skillRouterMaxBodyBytes)
	}
	if !utf8.ValidString(got) {
		t.Fatal("clipSkillBody split a UTF-8 code point")
	}
	if !strings.HasPrefix(body, got) {
		t.Fatal("clipped body is not a prefix of the original")
	}
}

func TestParseSkillMetaFrontmatter(t *testing.T) {
	raw := `---
name: ad-cs
description: "AD CS abuse"
phase: [exploit, post]
applies_to:
  kinds: [host, service]
  technologies: [active-directory]
  keywords: [ESC1, certipy]
requires_tools: [certipy]
success_check: "a certificate issued for another principal"
---

# AD CS
body text
`
	m := ParseSkillMeta("/tmp/ad-cs", raw)
	if m.Name != "ad-cs" || len(m.Phase) != 2 || m.Kinds[0] != "host" ||
		m.Technologies[0] != "active-directory" || m.Keywords[0] != "ESC1" ||
		m.RequiresTools[0] != "certipy" || m.SuccessCheck == "" {
		t.Fatalf("frontmatter parse failed: %+v", m)
	}
	if !strings.Contains(m.Body, "body text") {
		t.Fatalf("body not captured: %q", m.Body)
	}
}
