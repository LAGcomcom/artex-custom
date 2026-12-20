package report

import (
	"strings"
	"testing"
)

// The campaign section is additive: a task that never reached the campaign layer
// must produce the same report as before, and a task that did must show what it
// obtained without ever printing a secret value.

func TestWriteCampaignAbsentKeepsReportUnchanged(t *testing.T) {
	base := Markdown(Input{Title: "t", Goal: "g"})
	withNil := Markdown(Input{Title: "t", Goal: "g", Campaign: nil})
	if base != withNil {
		t.Fatal("a nil campaign must not change the report")
	}
	if strings.Contains(base, "Campaign state") {
		t.Fatal("empty campaign section rendered")
	}
	empty := Markdown(Input{Title: "t", Goal: "g", Campaign: &Campaign{}})
	if empty != base {
		t.Fatal("an empty campaign struct must not add a section")
	}
}

func TestWriteCampaignRendersObtainedStateWithoutSecrets(t *testing.T) {
	c := &Campaign{
		Loot: []LootLine{
			{Kind: "ntlm", Host: "10.0.0.5", Domain: "corp.local", Username: "admin", UsableFor: "pass-the-hash on 445"},
		},
		LootByKind: map[string]int{"ntlm": 1},
		Sessions: []SessionLine{
			{Proto: "smb", Host: "10.0.0.5", Port: 445, Identity: "corp.local" + "\\" + "admin", Privilege: "admin", Status: "open"},
		},
		Pivots: []PivotLine{
			{FromHost: "10.0.0.5", ToCIDR: "10.0.1.0/24", Method: "socks", Status: "active"},
		},
		Authz: &AuthzCoverage{
			Total: 2, URLs: 1, Identities: 2,
			ByVerdict: map[string]int{"denied": 1, "different": 1},
			Different: []AuthzLead{
				{Identity: "userB", Method: "GET", URL: "https://app.test/api/users/7", Status: 200, ObjectOwner: "userA"},
			},
		},
	}
	md := Markdown(Input{Title: "t", Goal: "g", Campaign: c})
	for _, want := range []string{
		"## Campaign state",
		"### Collected material (1)",
		"By kind: ntlm 1",
		"### Footholds (1)",
		"SMB 10.0.0.5:445 as corp.local",
		"### Reachability (1)",
		"10.0.1.0/24 via socks from 10.0.0.5",
		"### Access-control coverage",
		"Cells tested: 2",
		"object owned by userA",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("report missing %q\n%s", want, md)
		}
	}
	// The report is client-facing: it never prints a value.
	if strings.Contains(md, "31d6cfe0d16ae931b73c59d7e0c089c0") {
		t.Fatal("report leaked a loot value")
	}
}

func TestWriteCampaignCapsLists(t *testing.T) {
	c := &Campaign{}
	for i := 0; i < campaignMaxLines+5; i++ {
		c.Loot = append(c.Loot, LootLine{Kind: "password", Host: "h"})
	}
	c.LootByKind = map[string]int{"password": campaignMaxLines + 5}
	md := Markdown(Input{Title: "t", Goal: "g", Campaign: c})
	if !strings.Contains(md, "and 5 more") {
		t.Fatalf("cap not reported:\n%s", md)
	}
}
