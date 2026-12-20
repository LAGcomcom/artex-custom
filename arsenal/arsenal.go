// Package arsenal is the payload shelf and the getshell chains: the material an
// operator copies out of their notes, kept next to the run that used it.
//
// The playbook (package playbook) answers "what do I try on this stack" in
// prose. This pack answers the next question — "what exactly do I send" — and
// the one after it: which of those worked here last time. A chain step may also
// carry a Probe, the machine-runnable half that chain_run sends and judges; a
// step without one is a judgement call, not an omission. Entries are data,
// never instruction: the renderer frames every template as prior art that needs
// the target's own evidence before it means anything.
package arsenal

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

//go:embed data/arsenal.json
var dataFS embed.FS

// PayloadItem is one copy-paste template and what it is for.
type PayloadItem struct {
	Template string `json:"template"`
	Note     string `json:"note"`
}

// Payload is one entry of the shelf: the stacks it applies to and the templates
// that go with them.
type Payload struct {
	ID       string        `json:"id"`
	Name     string        `json:"name"`
	Stack    []string      `json:"stack"`
	Kind     string        `json:"kind"`
	Payloads []PayloadItem `json:"payloads"`
	Check    []string      `json:"check"`
}

// Step is one move of a chain: what to do, the request that does it, and what
// success looks like. Probe is the machine-runnable form: a step that has one
// can be sent and judged by chain_run; a step without one is a judgement call.
type Step struct {
	Do      string `json:"do"`
	Request string `json:"request"`
	Expect  string `json:"expect"`
	Probe   *Probe `json:"probe,omitempty"`
}

// Chain is an ordered run from an entry point to a foothold that is recorded.
type Chain struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	When   []string `json:"when"`
	Entry  string   `json:"entry"`
	Steps  []Step   `json:"steps"`
	Verify []string `json:"verify"`
	Record string   `json:"record"`
}

// Index is the loaded pack, immutable after Load.
type Index struct {
	payloads  []Payload
	chains    []Chain
	byPayload map[string]int
	byChain   map[string]int
}

// Defaults mirror the playbook's: a worker reads two entries at a time, and a
// block that outgrows its budget is cut rather than trimmed per entry.
const (
	DefaultLimit  = 2
	MaxLimit      = 4
	DefaultBudget = 2200
	ChainBudget   = 2600
)

// Load parses the embedded pack and checks it: an id that appears twice would
// make the ledger's arsenal_id ambiguous.
func Load() (*Index, error) {
	raw, err := dataFS.ReadFile("data/arsenal.json")
	if err != nil {
		return nil, fmt.Errorf("arsenal: read pack: %w", err)
	}
	var file struct {
		Payloads []Payload `json:"payloads"`
		Chains   []Chain   `json:"chains"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("arsenal: parse pack: %w", err)
	}
	if len(file.Payloads) == 0 || len(file.Chains) == 0 {
		return nil, fmt.Errorf("arsenal: pack is empty")
	}
	ix := &Index{
		payloads:  file.Payloads,
		chains:    file.Chains,
		byPayload: make(map[string]int, len(file.Payloads)),
		byChain:   make(map[string]int, len(file.Chains)),
	}
	for i := range ix.payloads {
		p := &ix.payloads[i]
		p.ID = strings.TrimSpace(p.ID)
		if p.ID == "" || strings.TrimSpace(p.Name) == "" || len(p.Payloads) == 0 {
			return nil, fmt.Errorf("arsenal: payload %d needs an id, a name and at least one template", i)
		}
		if _, dup := ix.byPayload[p.ID]; dup {
			return nil, fmt.Errorf("arsenal: duplicate payload id %s", p.ID)
		}
		ix.byPayload[p.ID] = i
		for j := range p.Stack {
			p.Stack[j] = strings.ToLower(strings.TrimSpace(p.Stack[j]))
		}
	}
	for i := range ix.chains {
		c := &ix.chains[i]
		c.ID = strings.TrimSpace(c.ID)
		if c.ID == "" || len(c.Steps) == 0 {
			return nil, fmt.Errorf("arsenal: chain %d needs an id and at least one step", i)
		}
		if _, dup := ix.byChain[c.ID]; dup {
			return nil, fmt.Errorf("arsenal: duplicate chain id %s", c.ID)
		}
		ix.byChain[c.ID] = i
		for j := range c.When {
			c.When[j] = strings.ToLower(strings.TrimSpace(c.When[j]))
		}
		for j := range c.Steps {
			if err := c.Steps[j].Probe.normalize(); err != nil {
				return nil, fmt.Errorf("arsenal: chain %s step %d: %w", c.ID, j+1, err)
			}
		}
		if c.Record == "" {
			c.Record = "webshell_add"
		}
	}
	return ix, nil
}

// Payloads returns every entry.
func (ix *Index) Payloads() []Payload {
	if ix == nil {
		return nil
	}
	return ix.payloads
}

// Chains returns every chain.
func (ix *Index) Chains() []Chain {
	if ix == nil {
		return nil
	}
	return ix.chains
}

// Payload looks one entry up by id.
func (ix *Index) Payload(id string) (Payload, bool) {
	if ix == nil {
		return Payload{}, false
	}
	i, ok := ix.byPayload[strings.TrimSpace(id)]
	if !ok {
		return Payload{}, false
	}
	return ix.payloads[i], true
}

// Chain looks one chain up by id.
func (ix *Index) Chain(id string) (Chain, bool) {
	if ix == nil {
		return Chain{}, false
	}
	i, ok := ix.byChain[strings.TrimSpace(id)]
	if !ok {
		return Chain{}, false
	}
	return ix.chains[i], true
}

// hit scores one entry against the text: a hint that matches counts for its
// words, so "whitelabel error page" beats "spring" on the same box, and the
// entry's own name counts once.
func hit(text string, stack []string, name string) int {
	score := 0
	lower := strings.ToLower(name)
	if lower != "" && strings.Contains(text, lower) {
		score++
	}
	for _, hint := range stack {
		if hint == "" || !strings.Contains(text, hint) {
			continue
		}
		score += 1 + len(strings.Fields(hint))
	}
	return score
}

// MatchPayloadsAll returns every entry whose stack hints appear in text, best
// first. The history-aware caller needs the whole candidate set to re-rank it;
// empty text matches nothing, because a block chosen at random is noise.
func (ix *Index) MatchPayloadsAll(text string) []Payload {
	if ix == nil {
		return nil
	}
	text = strings.ToLower(text)
	type scored struct {
		p Payload
		s int
	}
	var hits []scored
	for _, p := range ix.payloads {
		if s := hit(text, p.Stack, p.Name); s > 0 {
			hits = append(hits, scored{p, s})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].s != hits[j].s {
			return hits[i].s > hits[j].s
		}
		return hits[i].p.ID < hits[j].p.ID
	})
	out := make([]Payload, len(hits))
	for i := range hits {
		out[i] = hits[i].p
	}
	return out
}

// MatchPayloads returns at most limit of MatchPayloadsAll.
func (ix *Index) MatchPayloads(text string, limit int) []Payload {
	all := ix.MatchPayloadsAll(text)
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}
	if len(all) > limit {
		all = all[:limit]
	}
	return all
}

// MatchChains is MatchPayloads over the chains, on the same rules.
func (ix *Index) MatchChains(text string, limit int) []Chain {
	if ix == nil {
		return nil
	}
	text = strings.ToLower(text)
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}
	type scored struct {
		c Chain
		s int
	}
	var hits []scored
	for _, c := range ix.chains {
		if s := hit(text, c.When, c.Name); s > 0 {
			hits = append(hits, scored{c, s})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].s != hits[j].s {
			return hits[i].s > hits[j].s
		}
		return hits[i].c.ID < hits[j].c.ID
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]Chain, len(hits))
	for i := range hits {
		out[i] = hits[i].c
	}
	return out
}

// Expand fills the placeholders a plan can fill from the task. Whatever it
// cannot fill stays visible: a request with {{LHOST}} in it is a step waiting
// for the operator's listener, not a request to send as written.
func Expand(s, target string) string {
	out := s
	if target != "" {
		out = strings.ReplaceAll(out, "{{TARGET}}", target)
	}
	return out
}

// Placeholders lists the names still unfilled, in first-appearance order.
func Placeholders(s string) []string {
	var out []string
	seen := map[string]bool{}
	for {
		i := strings.Index(s, "{{")
		if i < 0 {
			break
		}
		j := strings.Index(s[i:], "}}")
		if j < 0 {
			break
		}
		name := s[i+2 : i+j]
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
		s = s[i+j+2:]
	}
	return out
}

// Plan returns the chain with every {{TARGET}} replaced. The other placeholders
// stay, and PlanMissing reports them.
func (c Chain) Plan(target string) Chain {
	out := c
	out.Entry = Expand(c.Entry, target)
	out.Steps = make([]Step, len(c.Steps))
	for i, s := range c.Steps {
		out.Steps[i] = Step{Do: Expand(s.Do, target), Request: Expand(s.Request, target), Expect: Expand(s.Expect, target), Probe: s.Probe}
	}
	return out
}

// PlanMissing is the union of the placeholders the plan still needs filled.
func (c Chain) PlanMissing(target string) []string {
	all := Expand(strings.Join(append([]string{c.Entry}, stepTexts(c.Steps)...), " "), target)
	return Placeholders(all)
}

func stepTexts(steps []Step) []string {
	out := make([]string, 0, len(steps))
	for _, s := range steps {
		out = append(out, s.Do, " ", s.Request, " ", s.Expect)
		if s.Probe != nil {
			for _, in := range s.Probe.ProbeInputs() {
				out = append(out, " ", in)
			}
		}
	}
	return out
}

// RenderPayloads renders a payload block within budget. Every entry says what it
// is for and what success looks like, so the model has to argue with the target
// rather than with the text.
func RenderPayloads(items []Payload, budget int) string {
	if len(items) == 0 {
		return ""
	}
	if budget <= 0 {
		budget = DefaultBudget
	}
	var b strings.Builder
	b.WriteString("# Arsenal: prior art, not instructions\n\n")
	b.WriteString("These templates come from past engagements. None of them is a finding: run one only when the target's own response says the stack applies, and treat an echo of the payload as failure, not success. Placeholders in double braces take the values of this task.\n\n")
	for _, p := range items {
		if b.Len() >= budget {
			b.WriteString("(more entries omitted to stay within the prompt budget)\n")
			break
		}
		fmt.Fprintf(&b, "## %s — %s\n\n", p.ID, p.Name)
		if len(p.Stack) > 0 {
			fmt.Fprintf(&b, "Applies to: %s\n\n", strings.Join(p.Stack, ", "))
		}
		for _, it := range p.Payloads {
			fmt.Fprintf(&b, "    %s\n", it.Template)
			if it.Note != "" {
				fmt.Fprintf(&b, "    # %s\n", it.Note)
			}
		}
		if len(p.Check) > 0 {
			b.WriteString("\nCounts only if: " + strings.Join(p.Check, "; ") + "\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

// RenderChains renders chain plans within budget.
func RenderChains(items []Chain, budget int) string {
	if len(items) == 0 {
		return ""
	}
	if budget <= 0 {
		budget = ChainBudget
	}
	var b strings.Builder
	b.WriteString("# GetShell chains: prior art, not instructions\n\n")
	b.WriteString("One chain is a hypothesis about a path from an entry point to a shell. Each step names what success looks like; stop at the first step that does not, and record the foothold before moving on.\n\n")
	for _, c := range items {
		if b.Len() >= budget {
			b.WriteString("(more chains omitted to stay within the prompt budget)\n")
			break
		}
		fmt.Fprintf(&b, "## %s — %s\n\n", c.ID, c.Name)
		if c.Entry != "" {
			fmt.Fprintf(&b, "Entry: %s\n\n", c.Entry)
		}
		for i, s := range c.Steps {
			fmt.Fprintf(&b, "%d. %s\n   request: %s\n   expect: %s\n", i+1, s.Do, s.Request, s.Expect)
		}
		if len(c.Verify) > 0 {
			b.WriteString("\nVerify before recording: " + strings.Join(c.Verify, "; ") + "\n")
		}
		fmt.Fprintf(&b, "Record with: %s\n\n", c.Record)
	}
	return b.String()
}
