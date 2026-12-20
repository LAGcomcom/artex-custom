package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestLLMTargetIncludesPort(t *testing.T) {
	for _, tc := range []struct {
		base string
		host string
		port int
	}{
		{"http://127.0.0.1:3425/v1", "127.0.0.1", 3425},
		{"https://LLM-Gateway.Example.NET/v1", "llm-gateway.example.net", 443},
		{"http://localhost/v1", "localhost", 80},
		{"", "", 0},
	} {
		s := &Server{llmCfg: agent.Config{BaseURL: tc.base}}
		host, port := s.llmTarget()
		if host != tc.host || port != tc.port {
			t.Errorf("llmTarget(%q) = %q:%d, want %q:%d", tc.base, host, port, tc.host, tc.port)
		}
	}
}
