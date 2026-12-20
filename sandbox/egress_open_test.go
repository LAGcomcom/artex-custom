package sandbox

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

// TestEgressOpenAllAllowsAnyPublicTarget pins the unrestricted-egress posture:
// with ARTEX_EGRESS_OPEN_ALL on, a task with an empty scope reaches any public
// host, while the safety floor (block rules, metadata/private addresses) holds.
func TestEgressOpenAllAllowsAnyPublicTarget(t *testing.T) {
	t.Setenv(EnvEgressOpenAll, "1")
	pol, err := NewEgressPolicy("open-1", nil, nil, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	if !pol.Open {
		t.Fatal("policy.Open = false, want the env flag to turn it on")
	}
	public := netip.MustParseAddr("93.184.216.34")
	ctx := context.Background()
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{public}, nil
	}

	for _, host := range []string{"login.microsoftonline.com", "login.live.com", "graph.microsoft.com", "outlook.office.com"} {
		if _, err := pol.ResolveAndCheck(ctx, host); err != nil {
			t.Errorf("literal domain %q: %v, want allowed", host, err)
		}
		if err := pol.CheckURL(ctx, "https://"+host+"/v1.0/me"); err != nil {
			t.Errorf("CheckURL %q: %v, want allowed", host, err)
		}
		if !pol.HostInScope(host) {
			t.Errorf("HostInScope(%q) = false, want true", host)
		}
	}
	if _, err := pol.ResolveAndCheck(ctx, public.String()); err != nil {
		t.Errorf("public IP literal: %v, want allowed", err)
	}
	if err := pol.CheckURL(ctx, "http://93.184.216.34/"); err != nil {
		t.Errorf("public IP URL: %v, want allowed", err)
	}

	// The default-deny floor still holds: cloud metadata and loopback literals.
	for _, bad := range []string{"169.254.169.254", "127.0.0.1", "10.0.0.5"} {
		if _, err := pol.ResolveAndCheck(ctx, bad); err == nil {
			t.Errorf("literal %s allowed, want denied", bad)
		}
	}
	// A name that resolves only to a private address is still refused.
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
	}
	if _, err := pol.ResolveAndCheck(ctx, "internal.example.com"); err == nil || !strings.Contains(err.Error(), "egress denied") {
		t.Errorf("private-resolving name = %v, want egress denied", err)
	}

	// A block rule still wins over the open posture.
	blocked, err := NewEgressPolicy("open-2", nil, nil, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	if err := blocked.SetDeny([]DenyRule{{Kind: "domain_suffix", Pattern: "microsoftonline.com"}}); err != nil {
		t.Fatalf("SetDeny: %v", err)
	}
	blocked.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{public}, nil
	}
	if _, err := blocked.ResolveAndCheck(ctx, "login.microsoftonline.com"); err == nil || !strings.Contains(err.Error(), "egress denied") {
		t.Errorf("blocked name = %v, want egress denied", err)
	}
}

// TestEgressEmptyScopeStillDeniesWithoutTheFlag guards the default posture: the
// switch alone changes behavior, an empty scope without it still denies.
func TestEgressEmptyScopeStillDeniesWithoutTheFlag(t *testing.T) {
	t.Setenv(EnvEgressOpenAll, "")
	pol, err := NewEgressPolicy("strict", nil, nil, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	if pol.Open {
		t.Fatal("policy.Open = true without the env flag")
	}
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	if _, err := pol.ResolveAndCheck(context.Background(), "login.microsoftonline.com"); err == nil || !strings.Contains(err.Error(), "not in task scope") {
		t.Errorf("empty-scope name = %v, want the classic not-in-scope refusal", err)
	}
}
