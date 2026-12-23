package agent

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/arsenal"
)

func TestChainCommandProbeHelper(t *testing.T) {
	if os.Getenv("ARTEX_CHAIN_HELPER") != "1" {
		return
	}
	fmt.Fprint(os.Stdout, "ok")
	os.Exit(0)
}

func TestChainCommandProbe(t *testing.T) {
	t.Setenv("ARTEX_CHAIN_HELPER", "1")
	p := arsenal.Probe{
		Protocol:       "command",
		Command:        os.Args[0],
		Args:           []string{"-test.run=TestChainCommandProbeHelper"},
		ExpectContains: []string{"ok"},
	}
	start := time.Now()
	result, err := runCommandProbe(t.Context(), p, "", nil, 5*time.Second)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if result.Body != "ok" {
		t.Fatalf("body = %q, want ok", result.Body)
	}
	if result.DurationMS < 0 || time.Since(start) > 10*time.Second {
		t.Fatalf("duration = %dms", result.DurationMS)
	}
}

func TestChainArtifactProbe(t *testing.T) {
	p := arsenal.Probe{
		Protocol:       "artifact",
		Generator:      "text",
		Path:           "report.txt",
		Body:           "hello",
		ExpectContains: []string{"report.txt"},
	}
	result, err := runArtifactProbe(t.Context(), p, "", nil, 5*time.Second)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(result.Body, "report.txt") {
		t.Fatalf("body = %q", result.Body)
	}
	for _, path := range strings.Split(result.Body, "\n") {
		if path != "" {
			_ = os.Remove(path)
		}
	}
}

func TestChainArtifactProbeRejectsUnknownGenerator(t *testing.T) {
	p := arsenal.Probe{Protocol: "artifact", Generator: "unknown", Body: "hello"}
	if _, err := runArtifactProbe(context.Background(), p, "", nil, time.Second); err == nil {
		t.Fatal("unknown generator was accepted")
	}
}
