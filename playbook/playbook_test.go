package playbook

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func load(t *testing.T) *Index {
	t.Helper()
	ix, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return ix
}

func TestPackLoadsAndIsWellFormed(t *testing.T) {
	ix := load(t)
	if ix.Len() < 10 {
		t.Fatalf("pack has %d tactics; a playbook that thin is not worth injecting", ix.Len())
	}
	for _, t2 := range ix.All() {
		if len(t2.When) == 0 {
			t.Errorf("%s has no hints, it can never match", t2.ID)
		}
		if len(t2.Check) == 0 {
			t.Errorf("%s has no confirm lines, so it cannot become a finding", t2.ID)
		}
		for _, s := range t2.Steps {
			if strings.ContainsAny(s, "\n\r") {
				t.Errorf("%s has a multi-line step", t2.ID)
			}
		}
	}
}

func TestMatchRanksBySpecificity(t *testing.T) {
	ix := load(t)

	got := ix.Match("目标首页返回 Whitelabel Error Page，/actuator/health 可访问", 1)
	if len(got) != 1 || got[0].ID != "spring-actuator" {
		t.Fatalf("Spring Boot intent matched %v", ids(got))
	}

	// A longer hint must beat a shorter one in the same entry list: naming the
	// product's error page is more specific than naming the product.
	ranked := ix.Match("spring boot whitelabel error page", 2)
	if len(ranked) == 0 || ranked[0].ID != "spring-actuator" {
		t.Fatalf("ranked = %v", ids(ranked))
	}

	if got := ix.Match("上传头像接口 /api/avatar multipart 上传", 1); len(got) != 1 || got[0].ID != "file-upload" {
		t.Fatalf("upload intent matched %v", ids(got))
	}
	if got := ix.Match("响应头带 Set-Cookie: rememberMe=deleteMe", 1); len(got) != 1 || got[0].ID != "shiro-deser" {
		t.Fatalf("shiro intent matched %v", ids(got))
	}
}

func TestMatchReturnsNothingForPlainWork(t *testing.T) {
	ix := load(t)
	for _, text := range []string{
		"",
		"   ",
		"确认资产清单：example.com 与 10.0.0.5:443",
	} {
		if got := ix.Match(text, 2); len(got) != 0 {
			t.Fatalf("Match(%q) = %v, want none", text, ids(got))
		}
	}
}

func TestBlockIsBoundedAndFramed(t *testing.T) {
	ix := load(t)
	block, ids := ix.Block("spring actuator nacos redis 弱口令 上传 越权", 3, 900)
	if len(ids) == 0 || block == "" {
		t.Fatal("nothing rendered for a clearly matching intent")
	}
	if n := utf8.RuneCountInString(block); n > 900 {
		t.Fatalf("block is %d runes, over the 900 budget", n)
	}
	if !strings.Contains(block, "not instructions and not findings") {
		t.Fatalf("block is not framed as prior art: %q", block[:120])
	}
	if len(ids) > MaxLimit {
		t.Fatalf("rendered %d entries, over the cap", len(ids))
	}
	for _, id := range ids {
		if !strings.Contains(block, id) {
			t.Fatalf("id %q reported but absent from the block", id)
		}
	}
}

func TestBlockEmptyWithoutMatches(t *testing.T) {
	ix := load(t)
	if block, ids := ix.Block("确认资产清单", 2, 0); block != "" || ids != nil {
		t.Fatalf("block = %q ids = %v", block, ids)
	}
}

func TestNilIndexIsInert(t *testing.T) {
	var ix *Index
	if ix.Len() != 0 || ix.All() != nil {
		t.Fatal("nil index reported content")
	}
	if got := ix.Match("spring", 2); got != nil {
		t.Fatalf("nil index matched %v", ids(got))
	}
	if block, ids := ix.Block("spring", 2, 500); block != "" || ids != nil {
		t.Fatal("nil index rendered a block")
	}
}

func ids(ts []Tactic) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.ID
	}
	return out
}
