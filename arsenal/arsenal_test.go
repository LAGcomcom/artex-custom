package arsenal

import (
	"strings"
	"testing"
)

func TestLoadPack(t *testing.T) {
	ix, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := len(ix.Payloads()); got < 25 {
		t.Errorf("payload shelf is thin: %d entries", got)
	}
	if got := len(ix.Chains()); got < 6 {
		t.Errorf("only %d chains", got)
	}
	for _, p := range ix.Payloads() {
		if p.Name == "" || len(p.Payloads) == 0 || len(p.Check) == 0 {
			t.Errorf("payload %s is missing a name, a template or a check", p.ID)
		}
		for _, it := range p.Payloads {
			if strings.TrimSpace(it.Template) == "" {
				t.Errorf("payload %s has an empty template", p.ID)
			}
		}
	}
	for _, c := range ix.Chains() {
		if len(c.Steps) < 3 {
			t.Errorf("chain %s has %d steps; a chain that short is a payload", c.ID, len(c.Steps))
		}
		if c.Record == "" {
			t.Errorf("chain %s does not say how to record the foothold", c.ID)
		}
	}
}

func TestMatchPrefersTheSpecificHint(t *testing.T) {
	ix, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := ix.MatchPayloads("GET /actuator/env 500 Whitelabel Error Page spring boot", 3)
	if len(got) == 0 {
		t.Fatal("no match for a Spring Boot box")
	}
	if got[0].ID != "spring-actuator-read" {
		t.Errorf("best match is %s, want spring-actuator-read", got[0].ID)
	}
	if none := ix.MatchPayloads("a static marketing site with no stack of its own", 3); len(none) != 0 {
		t.Errorf("matched %d entries on text with no stack: %v", len(none), none[0].ID)
	}
}

func TestMatchChainsOnEntryWording(t *testing.T) {
	ix, _ := Load()
	got := ix.MatchChains("the avatar upload is a multipart form", 3)
	if len(got) == 0 || got[0].ID != "upload-to-shell" {
		t.Fatalf("chain match: %v", idsOfChains(got))
	}
}

func idsOfChains(cs []Chain) []string {
	out := make([]string, len(cs))
	for i := range cs {
		out[i] = cs[i].ID
	}
	return out
}

func TestPlanFillsTheTargetAndKeepsTheRest(t *testing.T) {
	ix, _ := Load()
	c, ok := ix.Chain("redis-to-shell")
	if !ok {
		t.Fatal("redis-to-shell is missing")
	}
	plan := c.Plan("10.0.0.5:6379")
	if strings.Contains(plan.Steps[0].Request, "{{TARGET}}") {
		t.Error("Plan left {{TARGET}} in a request")
	}
	if !strings.Contains(plan.Steps[0].Request, "10.0.0.5:6379") {
		t.Error("Plan did not substitute the target")
	}
	missing := plan.PlanMissing("10.0.0.5:6379")
	joined := strings.Join(missing, ",")
	for _, want := range []string{"WRITE_DIR", "WRITE_FILE", "PAYLOAD", "LHOST", "LPORT"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing placeholders %v do not include %s", missing, want)
		}
	}
}

func TestRenderRespectsTheBudget(t *testing.T) {
	ix, _ := Load()
	big := RenderPayloads(ix.Payloads(), 0)
	if !strings.Contains(big, "prior art, not instructions") {
		t.Error("the block does not frame itself as prior art")
	}
	tiny := RenderPayloads(ix.Payloads(), 400)
	if len(tiny) >= len(big) {
		t.Error("a 400-byte budget produced the whole shelf")
	}
	if !strings.Contains(tiny, "omitted") {
		t.Error("a cut block does not say it was cut")
	}
}

func TestUnknownIDIsNotAPanic(t *testing.T) {
	ix, _ := Load()
	if _, ok := ix.Payload("no-such-entry"); ok {
		t.Error("an unknown payload id resolved")
	}
	if _, ok := ix.Chain("no-such-chain"); ok {
		t.Error("an unknown chain id resolved")
	}
	var nilIndex *Index
	if p, ok := nilIndex.Payload("x"); ok || p.ID != "" {
		t.Error("a nil index answered")
	}
}
