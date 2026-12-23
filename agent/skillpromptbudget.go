package agent

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// SkillPromptBudget is the deterministic byte/line budget for skill text
// injected into one worker run. Bytes are used instead of provider tokenizers:
// the cap is stable across models and cheap to enforce before a request leaves
// the process. The router's top-1 body is the only large block; alternatives
// are one-line descriptions.
type SkillPromptBudget struct {
	MaxBodyBytes    int
	MaxBodyLines    int
	MaxAlternatives int
}

// DefaultSkillPromptBudget matches the historical router limits so adding the
// accounting layer does not change existing prompts.
func DefaultSkillPromptBudget() SkillPromptBudget {
	return SkillPromptBudget{
		MaxBodyBytes:    skillRouterMaxBodyBytes,
		MaxBodyLines:    skillRouterMaxBodyLines,
		MaxAlternatives: 2,
	}
}

func (b SkillPromptBudget) normalized() SkillPromptBudget {
	if b.MaxBodyBytes <= 0 {
		b.MaxBodyBytes = skillRouterMaxBodyBytes
	}
	if b.MaxBodyLines <= 0 {
		b.MaxBodyLines = skillRouterMaxBodyLines
	}
	if b.MaxAlternatives < 0 {
		b.MaxAlternatives = 0
	}
	return b
}

// SkillPromptStats reports what one rendered skill block costs. TotalBytes is
// the UTF-8 byte size of the block; EstimatedTokens is a deliberately simple
// ~4 bytes/token estimate for logs and budgets, not a billing figure.
type SkillPromptStats struct {
	BodyBytes        int `json:"body_bytes"`
	AlternativeBytes int `json:"alternative_bytes"`
	TotalBytes       int `json:"total_bytes"`
	EstimatedTokens  int `json:"estimated_tokens"`
}

// RenderSkillBlockWithBudget is RenderSkillBlock with explicit limits. It is
// the Go adaptation of the prompt-compaction idea: only the selected skill
// gets its body, alternatives are capped, and the result reports its cost.
func RenderSkillBlockWithBudget(matches []SkillMatch, budget SkillPromptBudget) (string, SkillPromptStats) {
	if len(matches) == 0 {
		return "", SkillPromptStats{}
	}
	budget = budget.normalized()
	top := matches[0]
	var b strings.Builder
	b.WriteString("\n\n[Skill selected for this intent — follow its procedure; where the skill and your own plan disagree, the skill wins]\n")
	fmt.Fprintf(&b, "Skill: %s", top.Meta.Name)
	if top.Meta.SuccessCheck != "" {
		fmt.Fprintf(&b, " (proof: %s)", top.Meta.SuccessCheck)
	}
	b.WriteString("\n\n")
	body := strings.ReplaceAll(top.Meta.Body, "${SKILL_DIR}", top.Meta.Dir)
	body = strings.ReplaceAll(body, "{SKILL_DIR}", top.Meta.Dir)
	clipBody := clipSkillBodyBudget(body, budget.MaxBodyBytes, budget.MaxBodyLines)
	b.WriteString(clipBody)
	stats := SkillPromptStats{BodyBytes: len(clipBody)}
	alternatives := len(matches) - 1
	if alternatives > budget.MaxAlternatives {
		alternatives = budget.MaxAlternatives
	}
	if alternatives > 0 {
		b.WriteString("\n\n[Other skills that may apply — load with the Skill tool if the selected one does not fit]\n")
		for _, m := range matches[1 : 1+alternatives] {
			line := fmt.Sprintf("- %s: %s\n", m.Meta.Name, firstSentence(m.Meta.Description))
			stats.AlternativeBytes += len(line)
			b.WriteString(line)
		}
	}
	b.WriteString("\n[End skill block]")
	out := b.String()
	stats.TotalBytes = len(out)
	stats.EstimatedTokens = (stats.TotalBytes + 3) / 4
	return out, stats
}

func clipSkillBodyBudget(body string, maxBytes, maxLines int) string {
	body = strings.TrimSpace(body)
	if body == "" {
		return "(skill body is empty)"
	}
	if maxBytes <= 0 {
		maxBytes = skillRouterMaxBodyBytes
	}
	if maxLines <= 0 {
		maxLines = skillRouterMaxBodyLines
	}
	if len(body) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(body[cut]) {
			cut--
		}
		body = body[:cut]
	}
	lines := strings.Split(body, "\n")
	if len(lines) > maxLines {
		lines = lines[:maxLines]
		body = strings.Join(lines, "\n") + "\n… (truncated; load the full skill with the Skill tool)"
	}
	return body
}

// BlockForIntentWithStats is the worker-side convenience with cost reporting.
func (r *SkillRouter) BlockForIntentWithStats(q SkillQuery) (string, SkillPromptStats) {
	return RenderSkillBlockWithBudget(r.Rank(q, 3), DefaultSkillPromptBudget())
}
