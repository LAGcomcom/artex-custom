package agent

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode/utf8"
)

// Skill Router: choose which of an agent's visible skills applies to the intent
// about to run, and put that skill's instructions in front of the worker instead
// of trusting the model to open the Skill tool.
//
// Why this exists: on a live run with 36 skills assigned, the agent called Skill
// zero times across 485 trace records. A name-only index in the system prompt is
// not enough — the model has to be told, per intent, "this is the procedure".
//
// The router is a lexical ranker (BM25 over name+description+keywords+
// technologies, the same tokenizer as tool RAG), plus hard filters and a few
// structured boosts. It never invents a skill: only skills already visible to the
// agent are in the corpus.

// SkillQuery is one routing request: the work about to happen.
type SkillQuery struct {
	Phase        string          // current task phase ("" = no phase known)
	IntentText   string          // intent summary/action/description, free text
	AssetKinds   []string        // kinds of the intent's anchored assets
	Technologies []string        // technologies of those assets
	Available    map[string]bool // actool names available to this worker; nil = unknown (no requires_tools filter)
	// AvailableCommands is the worker's executable set (requires_commands); nil
	// with CapabilitiesKnown=false means unknown, which filters conservatively.
	AvailableCommands map[string]bool
	// AvailablePaths are worker-visible paths the skill may read (requires_paths).
	AvailablePaths map[string]bool
	// AvailableMCPs are MCP server/tool names available to this agent.
	AvailableMCPs map[string]bool
	// CapabilitiesKnown reports that Commands/Paths/MCPs came from a real probe
	// (or an explicit override). When false, any skill declaring a requirement is
	// filtered instead of being allowed optimistically.
	CapabilitiesKnown bool
	// Capabilities is the full model; when set it supersedes the maps above.
	Capabilities *CapabilityView
}

// SkillMatch is one ranked candidate.
type SkillMatch struct {
	Meta   SkillMeta
	Score  float64
	Reason string
}

// SkillRouter ranks a fixed corpus of skill metadata. Build once per agent
// assembly; Rank is pure and safe for concurrent use.
type SkillRouter struct {
	metas []SkillMeta
	docs  []map[string]int
	lens  []float64
	avg   float64
	idf   map[string]float64
}

const (
	skillRouterK1 = 1.2
	skillRouterB  = 0.75
	// skillRouterMaxBodyBytes bounds the top-1 instructions injected into the
	// system prompt. A skill longer than this still gets its opening section; the
	// worker can load the rest with the Skill tool.
	skillRouterMaxBodyBytes = 12 * 1024
	skillRouterMaxBodyLines = 200
)

// NewSkillRouter builds a router over the given skills. Duplicate names keep the
// first occurrence.
func NewSkillRouter(metas []SkillMeta) *SkillRouter {
	seen := map[string]bool{}
	r := &SkillRouter{idf: map[string]float64{}}
	df := map[string]int{}
	for _, m := range metas {
		if strings.TrimSpace(m.Name) == "" || seen[m.Name] {
			continue
		}
		seen[m.Name] = true
		r.metas = append(r.metas, m)
		text := skillDocText(m)
		tf := map[string]int{}
		var n float64
		for _, w := range tokenize(text) {
			tf[w]++
			n++
		}
		r.docs = append(r.docs, tf)
		r.lens = append(r.lens, n)
		r.avg += n
		for w := range tf {
			df[w]++
		}
	}
	if n := len(r.metas); n > 0 {
		r.avg /= float64(n)
		for w, c := range df {
			r.idf[w] = math.Log(1 + (float64(n)-float64(c)+0.5)/(float64(c)+0.5))
		}
	}
	return r
}

// Len reports how many skills the router can see.
func (r *SkillRouter) Len() int { return len(r.metas) }

// Metas returns a copy of the router corpus for code-owned prompt generation.
// Callers must not mutate skill metadata through this copy.
func (r *SkillRouter) Metas() []SkillMeta {
	if r == nil {
		return nil
	}
	out := make([]SkillMeta, len(r.metas))
	copy(out, r.metas)
	return out
}

func skillDocText(m SkillMeta) string {
	parts := []string{m.Name, m.Description}
	parts = append(parts, m.Keywords...)
	parts = append(parts, m.Technologies...)
	parts = append(parts, m.Kinds...)
	return strings.Join(parts, " ")
}

// Rank scores every skill for the query and returns the best k with score > 0.
// Hard filters: phase mismatch and unavailable required tools. A skill with no
// phase metadata passes every phase (backward compatible).
func (r *SkillRouter) Rank(q SkillQuery, k int) []SkillMatch {
	if r == nil || len(r.metas) == 0 || k <= 0 {
		return nil
	}
	qt := uniqueTokens(q.IntentText)
	if len(qt) == 0 {
		return nil
	}
	kindSet := lowerSet(q.AssetKinds)
	techSet := lowerSet(q.Technologies)

	var out []SkillMatch
	for i, m := range r.metas {
		if !m.HasPhase(q.Phase) {
			continue
		}
		caps := q.Capabilities
		if caps == nil {
			known := q.CapabilitiesKnown || q.AvailableCommands != nil || q.AvailablePaths != nil || q.AvailableMCPs != nil
			caps = &CapabilityView{
				Known:    known,
				Commands: q.AvailableCommands,
				Paths:    q.AvailablePaths,
				MCPs:     q.AvailableMCPs,
			}
		}
		if len(caps.NativeTools) == 0 && q.Available != nil {
			caps.NativeTools = q.Available
		}
		if q.Available != nil && len(m.RequiresTools) > 0 {
			missingTool := false
			for _, t := range m.RequiresTools {
				if !q.Available[t] {
					missingTool = true
					break
				}
			}
			if missingTool {
				continue
			}
		}
		if ev := EvaluateSkill(m, *caps, q.IntentText); !ev.OK {
			continue
		}

		var score float64
		var matched []string
		seen := map[string]bool{}
		for _, w := range qt {
			tf := r.docs[i][w]
			if tf == 0 {
				continue
			}
			if !seen[w] {
				matched = append(matched, w)
				seen[w] = true
			}
			f := float64(tf)
			score += r.idf[w] * f * (skillRouterK1 + 1) / (f + skillRouterK1*(1-skillRouterB+skillRouterB*r.lens[i]/r.avg))
		}
		if len(matched) == 0 {
			continue
		}
		// Structured boosts: explicit metadata beats incidental word overlap.
		var reasons []string
		if q.Phase != "" && len(m.Phase) > 0 {
			score += 2
			reasons = append(reasons, "phase="+q.Phase)
		}
		if intersectLower(kindSet, m.Kinds) {
			score += 2
			reasons = append(reasons, "asset-kind")
		}
		if intersectLower(techSet, m.Technologies) {
			score += 3
			reasons = append(reasons, "technology")
		}
		if len(reasons) == 0 {
			reasons = append(reasons, "terms:"+strings.Join(matched, ","))
		}
		out = append(out, SkillMatch{Meta: m, Score: score, Reason: strings.Join(reasons, " ")})
	}
	sort.SliceStable(out, func(a, b int) bool {
		if out[a].Score != out[b].Score {
			return out[a].Score > out[b].Score
		}
		return out[a].Meta.Name < out[b].Meta.Name
	})
	if len(out) > k {
		out = out[:k]
	}
	return out
}

// RenderSkillBlock renders the routing decision for the system prompt. Top-1 gets
// its instructions inline (bounded); the rest are one-line alternatives. Returns
// "" when nothing matched, so a worker with no matching skill is unchanged.
func RenderSkillBlock(matches []SkillMatch) string {
	if len(matches) == 0 {
		return ""
	}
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
	b.WriteString(clipSkillBody(body))
	if len(matches) > 1 {
		b.WriteString("\n\n[Other skills that may apply — load with the Skill tool if the selected one does not fit]\n")
		for _, m := range matches[1:] {
			fmt.Fprintf(&b, "- %s: %s\n", m.Meta.Name, firstSentence(m.Meta.Description))
		}
	}
	b.WriteString("\n[End skill block]")
	return b.String()
}

// BlockForIntent is the worker-side convenience: rank, then render.
func (r *SkillRouter) BlockForIntent(q SkillQuery) string {
	return RenderSkillBlock(r.Rank(q, 3))
}

func clipSkillBody(body string) string {
	body = strings.TrimSpace(body)
	if body == "" {
		return "(skill body is empty)"
	}
	// Truncate on a rune boundary, never in the middle of a UTF-8 code point,
	// while keeping the byte ceiling (runes can be up to 4 bytes each).
	if len(body) > skillRouterMaxBodyBytes {
		cut := skillRouterMaxBodyBytes
		for cut > 0 && !utf8.RuneStart(body[cut]) {
			cut--
		}
		body = body[:cut]
	}
	lines := strings.Split(body, "\n")
	if len(lines) > skillRouterMaxBodyLines {
		lines = lines[:skillRouterMaxBodyLines]
		body = strings.Join(lines, "\n") + "\n… (truncated; load the full skill with the Skill tool)"
	}
	return body
}

func firstSentence(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, ".\n"); i > 0 && i < 160 {
		return s[:i+1]
	}
	if len(s) > 160 {
		return s[:160] + "…"
	}
	return s
}

// skillStopwords are query words with no routing signal. Without them a phrase
// like "for the user" matches every skill's prose ("for" appears in most
// descriptions) and produces a false positive instead of no match.
var skillStopwords = map[string]bool{
	"a": true, "an": true, "and": true, "any": true, "are": true, "as": true, "at": true,
	"be": true, "by": true, "for": true, "from": true, "has": true, "have": true,
	"in": true, "into": true, "is": true, "it": true, "its": true, "of": true,
	"on": true, "or": true, "that": true, "the": true, "their": true, "then": true,
	"this": true, "to": true, "via": true, "was": true, "were": true, "will": true,
	"with": true, "within": true, "without": true, "you": true, "your": true,
}

func uniqueTokens(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, w := range tokenize(s) {
		if len(w) < 2 || skillStopwords[w] || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

func lowerSet(in []string) map[string]bool {
	m := map[string]bool{}
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			m[s] = true
		}
	}
	return m
}

func intersectLower(set map[string]bool, list []string) bool {
	for _, s := range list {
		if set[strings.ToLower(strings.TrimSpace(s))] {
			return true
		}
	}
	return false
}
