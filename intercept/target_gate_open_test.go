package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestScopeGrantCoverWildcard pins the unrestricted-egress grant set the db
// layer reports under ARTEX_EGRESS_OPEN_ALL: it must cover every domain, every
// IP literal and every range, IPv4 and IPv6 alike, while a scoped grant set
// still refuses an unrelated target.
func TestScopeGrantCoverWildcard(t *testing.T) {
	open := []db.ScopeEgress{
		{Kind: "domain", Value: "*"},
		{Kind: "cidr", Value: "0.0.0.0/0"},
		{Kind: "cidr", Value: "::/0"},
	}
	cases := []*checkedTarget{
		{Target: Target{Host: "login.microsoftonline.com", Port: 443, Kind: TargetDomain}},
		{Target: Target{Host: "outlook.office.com", Port: 443, Kind: TargetDomain}},
		{Target: Target{Host: "198.51.100.7", Port: 80, Kind: TargetIP}},
		{Target: Target{Host: "2606:4700::1", Port: 443, Kind: TargetIP}},
		{Target: Target{Host: "203.0.113.0/24", Port: 0, Kind: TargetCIDR}},
	}
	for _, ct := range cases {
		if !scopeGrantCover(open, ct) {
			t.Errorf("wildcard grants do not cover %s (%s)", ct.Host, ct.Kind)
		}
	}

	scoped := []db.ScopeEgress{{Kind: "domain", Value: "lab.test"}, {Kind: "cidr", Value: "192.0.2.0/24"}}
	if scopeGrantCover(scoped, &checkedTarget{Target: Target{Host: "login.microsoftonline.com", Port: 443, Kind: TargetDomain}}) {
		t.Error("a scoped grant set must not cover an unrelated domain")
	}
	if !scopeGrantCover(scoped, &checkedTarget{Target: Target{Host: "app.lab.test", Port: 443, Kind: TargetDomain}}) {
		t.Error("a scoped grant set must still cover its own subdomain")
	}
}
