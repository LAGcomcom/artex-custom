package agent

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func budgetTestMatch(name, body string) SkillMatch {
	return SkillMatch{Meta: SkillMeta{
		Name:        name,
		Description: name + " test skill",
		Body:        body,
	}}
}

func TestRenderSkillBlockDefaultBudgetKeepsBodyAndTerminator(t *testing.T) {
	body := "# Procedure\n\n1. Inspect the login form.\n2. Confirm SQL injection with a boolean payload."
	block := RenderSkillBlock([]SkillMatch{budgetTestMatch("web-sqli", body)})

	if !strings.Contains(block, "Confirm SQL injection") {
		t.Fatalf("default budget dropped the skill body: %q", block)
	}
	if !strings.Contains(block, "Skill: web-sqli") {
		t.Fatalf("block missing skill name: %q", block)
	}
	if !strings.Contains(block, "[End skill block]") {
		t.Fatalf("block missing terminator: %q", block)
	}
}

func TestRenderSkillBlockExpandsSkillDirInBudgetRenderer(t *testing.T) {
	m := budgetTestMatch("api-recon", "run ${SKILL_DIR}/scripts/harvest_static.py")
	m.Meta.Dir = "/app/skills/api-recon"
	block := RenderSkillBlock([]SkillMatch{m})

	if !strings.Contains(block, "/app/skills/api-recon/scripts/harvest_static.py") {
		t.Fatalf("SKILL_DIR was not expanded: %q", block)
	}
	if strings.Contains(block, "${SKILL_DIR}") {
		t.Fatalf("SKILL_DIR placeholder leaked: %q", block)
	}
}

func TestRenderSkillBlockSmallBudgetTruncatesBodyAndKeepsUTF8(t *testing.T) {
	body := strings.Repeat("攻", 200) // 3 bytes per rune
	block, stats := RenderSkillBlockWithBudget([]SkillMatch{budgetTestMatch("cjk", body)}, SkillPromptBudget{
		MaxBodyBytes:    10,
		MaxBodyLines:    100,
		MaxAlternatives: 0,
	})

	if !utf8.ValidString(block) {
		t.Fatalf("small budget split a UTF-8 code point: %q", block)
	}
	if stats.BodyBytes >= len(body) {
		t.Fatalf("body was not truncated: body_bytes=%d original=%d", stats.BodyBytes, len(body))
	}
	if stats.BodyBytes > 10 {
		t.Fatalf("body exceeded byte budget: body_bytes=%d budget=10", stats.BodyBytes)
	}
	if !strings.Contains(block, strings.Repeat("攻", 3)) {
		t.Fatalf("truncated body lost the expected UTF-8 prefix: %q", block)
	}
	if !strings.Contains(block, "[End skill block]") {
		t.Fatalf("truncated block missing terminator: %q", block)
	}
}

func TestSkillPromptLineBudgetTruncates(t *testing.T) {
	body := "line one\nline two\nline three\nline four"
	block, stats := RenderSkillBlockWithBudget([]SkillMatch{budgetTestMatch("lines", body)}, SkillPromptBudget{
		MaxBodyBytes:    4096,
		MaxBodyLines:    2,
		MaxAlternatives: 0,
	})

	if strings.Contains(block, "line four") {
		t.Fatalf("line budget did not truncate: %q", block)
	}
	if !strings.Contains(block, "truncated; load the full skill") {
		t.Fatalf("truncated body missing notice: %q", block)
	}
	if stats.BodyBytes <= 0 {
		t.Fatalf("stats did not account for the clipped body: %+v", stats)
	}
}

func TestRenderSkillBlockMaxAlternatives(t *testing.T) {
	matches := []SkillMatch{
		budgetTestMatch("top", "top body"),
		budgetTestMatch("alt-1", ""),
		budgetTestMatch("alt-2", ""),
		budgetTestMatch("alt-3", ""),
	}

	block, stats := RenderSkillBlockWithBudget(matches, SkillPromptBudget{
		MaxBodyBytes:    4096,
		MaxBodyLines:    50,
		MaxAlternatives: 1,
	})
	if !strings.Contains(block, "alt-1") {
		t.Fatalf("first alternative missing: %q", block)
	}
	if strings.Contains(block, "alt-2") || strings.Contains(block, "alt-3") {
		t.Fatalf("MaxAlternatives=1 admitted extra alternatives: %q", block)
	}
	if stats.AlternativeBytes <= 0 {
		t.Fatalf("alternative bytes not counted: %+v", stats)
	}

	// The default budget caps at two alternatives, matching Rank(q, 3).
	defBlock := RenderSkillBlock(matches)
	if !strings.Contains(defBlock, "alt-1") || !strings.Contains(defBlock, "alt-2") {
		t.Fatalf("default budget dropped allowed alternatives: %q", defBlock)
	}
	if strings.Contains(defBlock, "alt-3") {
		t.Fatalf("default budget admitted more than two alternatives: %q", defBlock)
	}
}

func TestSkillPromptStatsAccounting(t *testing.T) {
	block, stats := RenderSkillBlockWithBudget([]SkillMatch{
		budgetTestMatch("stats-top", "a reasonably sized skill body\nsecond line"),
		budgetTestMatch("stats-alt", ""),
	}, DefaultSkillPromptBudget())

	if stats.TotalBytes != len(block) {
		t.Fatalf("TotalBytes=%d, rendered block=%d", stats.TotalBytes, len(block))
	}
	if stats.BodyBytes <= 0 || stats.BodyBytes > stats.TotalBytes {
		t.Fatalf("BodyBytes out of range: %+v", stats)
	}
	if stats.AlternativeBytes <= 0 || stats.AlternativeBytes > stats.TotalBytes {
		t.Fatalf("AlternativeBytes out of range: %+v", stats)
	}
	if stats.EstimatedTokens != (stats.TotalBytes+3)/4 {
		t.Fatalf("EstimatedTokens=%d, want ceil(%d/4)=%d", stats.EstimatedTokens, stats.TotalBytes, (stats.TotalBytes+3)/4)
	}
	if stats.EstimatedTokens <= 0 {
		t.Fatalf("EstimatedTokens should be positive: %+v", stats)
	}
}

func TestBlockForIntentUsesSkillPromptBudget(t *testing.T) {
	r := NewSkillRouter([]SkillMeta{
		{Name: "sql-skill", Description: "sql injection testing", Keywords: []string{"sql", "injection"}},
		{Name: "xss-skill", Description: "cross site scripting testing", Keywords: []string{"xss"}},
	})
	q := SkillQuery{IntentText: "sql injection testing"}

	wantMatches := r.Rank(q, 3)
	if len(wantMatches) == 0 {
		t.Fatal("test router produced no matches")
	}
	want, _ := RenderSkillBlockWithBudget(wantMatches, DefaultSkillPromptBudget())
	if got := r.BlockForIntent(q); got != want {
		t.Fatalf("BlockForIntent diverged from the budget renderer:\n got %q\nwant %q", got, want)
	}
}

func TestRenderSkillBlockNoMatchesIsEmpty(t *testing.T) {
	block, stats := RenderSkillBlockWithBudget(nil, DefaultSkillPromptBudget())
	if block != "" {
		t.Fatalf("empty matches should render empty, got %q", block)
	}
	if stats != (SkillPromptStats{}) {
		t.Fatalf("empty matches should have zero stats, got %+v", stats)
	}
	if RenderSkillBlock(nil) != "" {
		t.Fatal("RenderSkillBlock(nil) should be empty")
	}
}
