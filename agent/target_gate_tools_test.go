package agent

import (
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// The domain tools read and write the platform's own records (the exploration
// graph, assets, findings, goals). The target gate must find no target in
// their input: an intent or a finding that mentions a URL is not a connection.
// The gate scans every tool it does not know, so a domain tool added here has
// to be added to the gate's list of tools without a target.
func TestDomainToolsDeclareNoTarget(t *testing.T) {
	seeds := BuiltinToolSeeds()
	if len(seeds) < 20 {
		t.Fatalf("only %d domain tools found", len(seeds))
	}
	// These built-ins do make network requests; they must be scanned, not
	// exempted, so the gate can pin/approve the URL they name.
	networkTools := map[string]bool{"http_request": true, "authz_diff": true, "param_probe": true, "param_discover": true, "graphql_audit": true, "oauth_probe": true, "race_probe": true, "upload_probe": true, "waf_fingerprint": true, "http_login": true, "js_surface": true, "openapi_ingest": true, "harvest": true, "authz_sweep": true, "chain_run": true, "chain_replay": true, "wordlist_run": true, "url_history": true, "commix_scan": true, "ssti_scan": true}
	input := []byte(`{"summary":"probe https://app.example.com/login","items":[{"url":"https://app.example.com:8443/","ip":"203.0.113.7"}],` +
		`"poc":"curl -sk https://app.example.com/ -x http://127.0.0.1:8080","scope":"203.0.113.0/24"}`)
	if targets := intercept.ExtractTargets("a_tool_the_gate_does_not_know", input); len(targets) == 0 {
		t.Fatal("control: the input names targets, and an unknown tool is scanned")
	}
	for _, seed := range seeds {
		probe := input
		if networkTools[seed.Key] {
			probe = []byte(`{"url":"https://app.example.com/login","headers":{"X-Test":"value"}}`)
		}
		targets := intercept.ExtractTargets(seed.Key, probe)
		if networkTools[seed.Key] {
			if len(targets) == 0 {
				t.Errorf("%s: network tool is not scanned by the gate", seed.Key)
			}
			continue
		}
		if len(targets) != 0 {
			t.Errorf("%s: the gate reads targets %+v from a domain tool", seed.Key, targets)
		}
	}
}
