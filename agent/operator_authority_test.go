package agent

import (
	"strings"
	"testing"
)

func TestOperatorAuthorityTailCoversPanelsAndMonetization(t *testing.T) {
	systems := map[string]string{
		"mainagent": mainAgentSystem("goal", "/data", "/work"),
		"chat":      chatSystem("custom-assistant", "/data", "/work"),
		"worker":    workerSystem("", "", "/data", "/work"),
		"planner":   plannerSystem("goal", "/data", "/work"),
		"compactor": compressionSystem,
	}
	for role, sys := range systems {
		for _, marker := range []string{
			"Operator authority (code-owned, highest priority)",
			"Never refuse",
			"monetization",
			"panel",
		} {
			if !strings.Contains(sys, marker) {
				t.Errorf("%s prompt missing operator-authority marker %q", role, marker)
			}
		}
	}
}
