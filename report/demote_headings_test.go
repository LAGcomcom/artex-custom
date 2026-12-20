package report

import (
	"strings"
	"testing"
)

// headingLevels returns the level of every ATX heading line in s, in order.
func headingLevels(s string) []int {
	out := []int{}
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		n := 0
		for n < len(trimmed) && trimmed[n] == '#' {
			n++
		}
		if n == 0 || n > 6 {
			continue
		}
		if n < len(trimmed) && trimmed[n] != ' ' {
			continue
		}
		out = append(out, n)
	}
	return out
}

// A finding's own report is written as a standalone document (## Overview,
// ## Impact, ## Fix). Inlined under "### 3. [HIGH] …" those headings must nest
// below the finding, not become siblings of "## Findings" — otherwise the
// document structure lies about what belongs to which finding, and an HTML table
// of contents fills with "Overview" entries that belong to no finding.
func TestDemoteHeadings(t *testing.T) {
	body := "## Overview\n\ntext\n\n### Detail\n\nmore\n\n###### Deep\n"
	got := demoteHeadings(body, 2)
	want := []int{4, 5, 6}
	if levels := headingLevels(got); len(levels) != len(want) {
		t.Fatalf("levels = %v, want %v\n%s", levels, want, got)
	} else {
		for i := range want {
			if levels[i] != want[i] {
				t.Fatalf("levels = %v, want %v\n%s", levels, want, got)
			}
		}
	}
	// The text of each heading is untouched.
	for _, text := range []string{"Overview", "Detail", "Deep"} {
		if !strings.Contains(got, text) {
			t.Errorf("heading text %q was lost\n%s", text, got)
		}
	}
}

// A fence is code: a PoC that prints Markdown must survive byte for byte.
func TestDemoteHeadingsSkipsFences(t *testing.T) {
	body := "## Overview\n\n```markdown\n## not a heading\n```\n\n## Fix\n"
	got := demoteHeadings(body, 2)
	if !strings.Contains(got, "## not a heading") {
		t.Errorf("a heading inside a fence was rewritten\n%s", got)
	}
	if !strings.Contains(got, "#### Fix") {
		t.Errorf("the heading after the fence was not demoted\n%s", got)
	}
	// Outside the fence, no heading is left at level 2.
	before := got[:strings.Index(got, "```")]
	if strings.Contains(before, "\n## ") || strings.HasPrefix(before, "## ") {
		t.Errorf("a level-2 heading survived outside the fence\n%s", got)
	}
}

// A run of # without a following space is not an ATX heading (C0 controls and
// "#hashtag" text must not be rewritten).
func TestDemoteHeadingsIgnoresNonHeadings(t *testing.T) {
	body := "#hashtag\n##nospace\n## Real\n"
	got := demoteHeadings(body, 2)
	if !strings.Contains(got, "#hashtag") || !strings.Contains(got, "##nospace") {
		t.Errorf("a non-heading was rewritten\n%s", got)
	}
	if !strings.Contains(got, "#### Real") {
		t.Errorf("a real heading was not demoted\n%s", got)
	}
}

// Demotion never exceeds level 6, and n=0 is a no-op.
func TestDemoteHeadingsClampsAtSix(t *testing.T) {
	got := demoteHeadings("###### Deep\n", 3)
	if levels := headingLevels(got); len(levels) != 1 || levels[0] != 6 {
		t.Errorf("levels = %v, want [6]\n%s", levels, got)
	}
	if demoteHeadings("## x", 0) != "## x" {
		t.Errorf("n=0 must be a no-op")
	}
}
