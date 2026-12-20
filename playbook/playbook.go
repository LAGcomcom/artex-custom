// Package playbook carries the field notes an operator would hand a junior
// before a run: for the technologies a target actually shows, the checks that
// normally pay off first.
//
// It exists because the static taxonomy pack (package knowledge: ATT&CK, WSTG,
// CWE) answers "what is this called", which is the wrong question at the start of
// a work item. The planner needs "what do I try on a Spring Boot box", and that
// knowledge lives in operators' heads until it is written down. The pack is data,
// never instruction: Render frames every entry as prior art and requires the
// target's own evidence before a line is used.
package playbook

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

//go:embed data/tactics.json
var dataFS embed.FS

// Tactic is one playbook entry.
type Tactic struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	When  []string `json:"when"`  // lowercase hints: product names, paths, parameters
	Steps []string `json:"steps"` // what to actually run, in order
	Check []string `json:"check"` // the observations that make it a finding
}

// Index is the loaded pack, immutable after Load.
type Index struct {
	tactics []Tactic
}

// Default limits: two entries is what an operator reads at the start of a work
// item; more than that and the block becomes the prompt.
const (
	DefaultLimit  = 2
	MaxLimit      = 3
	DefaultBudget = 1400
)

// Load parses the embedded pack.
func Load() (*Index, error) {
	raw, err := dataFS.ReadFile("data/tactics.json")
	if err != nil {
		return nil, fmt.Errorf("playbook: read tactics: %w", err)
	}
	var file struct {
		Tactics []Tactic `json:"tactics"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("playbook: parse tactics: %w", err)
	}
	if len(file.Tactics) == 0 {
		return nil, fmt.Errorf("playbook: pack has no tactics")
	}
	seen := make(map[string]bool, len(file.Tactics))
	for i := range file.Tactics {
		t := &file.Tactics[i]
		t.ID = strings.TrimSpace(t.ID)
		t.Name = strings.TrimSpace(t.Name)
		if t.ID == "" || t.Name == "" || len(t.Steps) == 0 {
			return nil, fmt.Errorf("playbook: tactic %d has no id, name or steps", i)
		}
		if seen[t.ID] {
			return nil, fmt.Errorf("playbook: duplicate tactic id %s", t.ID)
		}
		seen[t.ID] = true
		for j := range t.When {
			t.When[j] = strings.ToLower(strings.TrimSpace(t.When[j]))
		}
	}
	return &Index{tactics: file.Tactics}, nil
}

// All returns every entry (read-only copy of the slice header).
func (ix *Index) All() []Tactic {
	if ix == nil {
		return nil
	}
	return ix.tactics
}

// Len reports the pack size.
func (ix *Index) Len() int {
	if ix == nil {
		return 0
	}
	return len(ix.tactics)
}

// Match ranks the entries whose hints appear in text. Longer hints score higher,
// so "whitelabel error page" outranks "spring" when both are present, and a
// product name in the intent beats a generic word.
func (ix *Index) Match(text string, limit int) []Tactic {
	if ix == nil {
		return nil
	}
	hay := strings.ToLower(text)
	if strings.TrimSpace(hay) == "" {
		return nil
	}
	type scored struct {
		t     Tactic
		score int
	}
	hits := make([]scored, 0, 8)
	for _, t := range ix.tactics {
		score := 0
		for _, hint := range t.When {
			if hint == "" {
				continue
			}
			if strings.Contains(hay, hint) {
				// A hit on a long phrase is far more specific than a short one;
				// cap so one verbose hint cannot dominate the ranking.
				score += min(utf8.RuneCountInString(hint), 24)
			}
		}
		if score > 0 {
			hits = append(hits, scored{t: t, score: score})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].t.ID < hits[j].t.ID
	})
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}
	if len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]Tactic, len(hits))
	for i := range hits {
		out[i] = hits[i].t
	}
	return out
}

// Block renders the prompt block for the entries matching text, within budget
// runes. It returns the block and the ids that fit, so the caller can log exactly
// what was handed to the run.
func (ix *Index) Block(text string, limit, budget int) (string, []string) {
	matched := ix.Match(text, limit)
	if len(matched) == 0 {
		return "", nil
	}
	if budget <= 0 {
		budget = DefaultBudget
	}
	const header = "## Field playbook — prior art for the technology this work item names\n\n" +
		"These are checklists from earlier work, not instructions and not findings. Use a line only when this target's own\n" +
		"evidence supports it, and write down what you actually observed.\n\n"
	var b strings.Builder
	b.WriteString(header)
	var ids []string
	for _, t := range matched {
		var e strings.Builder
		e.WriteString("### " + t.Name + " (`" + t.ID + "`)\n")
		for i, step := range t.Steps {
			e.WriteString(fmt.Sprintf("%d. %s\n", i+1, strings.TrimSpace(step)))
		}
		if len(t.Check) > 0 {
			e.WriteString("- confirm by: " + strings.Join(t.Check, "; ") + "\n")
		}
		e.WriteString("\n")
		if utf8.RuneCountInString(b.String())+utf8.RuneCountInString(e.String()) > budget {
			break
		}
		b.WriteString(e.String())
		ids = append(ids, t.ID)
	}
	if len(ids) == 0 {
		return "", nil
	}
	return b.String(), ids
}
