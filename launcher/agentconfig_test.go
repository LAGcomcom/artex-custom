package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeeperRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AppData", dir)
	old := agentConfigDir()
	_ = old
	k := newKeeper()
	if err := k.Set("openai", "api-key", "sk-test-1234567890abcdef", "测试用"); err != nil {
		t.Fatalf("set: %v", err)
	}
	list := k.List()
	if len(list) != 1 || list[0].Name != "openai" || list[0].Cipher != "" {
		t.Fatalf("list: %+v", list)
	}
	if list[0].Masked == "sk-test-1234567890abcdef" {
		t.Fatalf("masked leaks plaintext: %s", list[0].Masked)
	}
	v, err := k.Reveal("openai")
	if err != nil || v != "sk-test-1234567890abcdef" {
		t.Fatalf("reveal: %q %v", v, err)
	}
	if err := k.Set("openai", "api-key", "sk-rotated-0000111122223333", ""); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if v, _ := k.Reveal("openai"); v != "sk-rotated-0000111122223333" {
		t.Fatalf("rotate value: %q", v)
	}
	if err := k.Delete("openai"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := k.Reveal("openai"); err == nil {
		t.Fatalf("reveal after delete should fail")
	}
	if _, err := os.Stat(filepath.Join(agentConfigDir(), "keeper.json")); err != nil {
		t.Fatalf("keeper file: %v", err)
	}
}

func TestAgentConfigRoundTrip(t *testing.T) {
	t.Setenv("AppData", t.TempDir())
	c := defaultAgentConfig()
	c.Model = "auto/gpt-6.2-sol"
	c.Thinking = "high"
	c.AutoModel = true
	if err := saveAgentConfig(c); err != nil {
		t.Fatalf("save: %v", err)
	}
	got := loadAgentConfig()
	if got.Model != c.Model || got.Thinking != "high" || !got.AutoModel {
		t.Fatalf("load: %+v", got)
	}
	if got.effectiveModel() != agentAutoModel {
		t.Fatalf("effective model: %s", got.effectiveModel())
	}
	if got.effectiveThinking() != "high" {
		t.Fatalf("effective thinking: %s", got.effectiveThinking())
	}
	c2 := defaultAgentConfig()
	c2.Thinking = agentThinkingAuto
	if c2.effectiveThinking() != "medium" {
		t.Fatalf("auto thinking should fall back to medium, got %s", c2.effectiveThinking())
	}
	c3 := defaultAgentConfig()
	c3.BaseURL = "http://127.0.0.1:9999"
	if n := c3.normalized(); n.BaseURL != "http://127.0.0.1:9999/v1" {
		t.Fatalf("base url normalize: %s", n.BaseURL)
	}
}
