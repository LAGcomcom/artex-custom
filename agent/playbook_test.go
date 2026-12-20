package agent

import (
	"context"
	"strings"
	"testing"
)

func TestPlaybookBlockContext(t *testing.T) {
	if got := playbookBlockFrom(context.Background()); got != "" {
		t.Fatalf("background ctx carried %q", got)
	}
	ctx := WithPlaybookBlock(context.Background(), "## Field playbook")
	if got := playbookBlockFrom(ctx); !strings.Contains(got, "Field playbook") {
		t.Fatalf("block not attached: %q", got)
	}
	// An empty block must not change the context, so the framing layer stays off.
	if WithPlaybookBlock(ctx, "") != ctx {
		t.Fatal("an empty block replaced the context")
	}
}

func TestFramePlaybookBlock(t *testing.T) {
	if framePlaybookBlock("") != "" {
		t.Fatal("empty block produced a frame")
	}
	framed := framePlaybookBlock("### Spring Boot Actuator\n1. GET /actuator")
	if !strings.Contains(framed, "field=playbook") {
		t.Fatalf("block is not framed as data: %q", framed)
	}
	if !strings.Contains(framed, "GET /actuator") {
		t.Fatal("framing dropped the content")
	}
}
