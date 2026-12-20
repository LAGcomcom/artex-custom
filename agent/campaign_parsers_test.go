package agent

import (
	"strings"
	"testing"
)

// The parsers are the deterministic half of campaign_ingest: they must turn real
// tool output into loot/sessions/entities without inventing anything, and they
// must never promote a lead to a finding.

func TestParseNetExecLogSuccessAndFailure(t *testing.T) {
	log := strings.Join([]string{
		"SMB                      10.0.0.5       445    DC01             [*] Windows Server 2019 (name:DC01) (domain:corp.local)",
		"SMB                      10.0.0.5       445    DC01             [+] corp.local\\svc_backup:Passw0rd! (Pwn3d!)",
		"LDAP                     10.0.0.5       389    DC01             [+] corp.local\\svc_backup:Passw0rd!",
		"WINRM                    10.0.0.9       5985   WEB01            [-] corp.local\\svc_backup:WrongPass",
		"SMB                      10.0.0.7       445    FS01             [+] guest:",
	}, "\n")
	res := &campaignParseResult{}
	if err := parseNetExecLog(strings.NewReader(log), res); err != nil {
		t.Fatal(err)
	}
	if len(res.Loot) != 2 {
		t.Fatalf("loot = %+v, want 2 entries (the two successful user:secret lines)", res.Loot)
	}
	first := res.Loot[0]
	if first.Username != "svc_backup" || first.Domain != "corp.local" || first.Value != "Passw0rd!" || first.Kind != "password" {
		t.Fatalf("loot[0] = %+v", first)
	}
	if first.Host != "10.0.0.5" {
		t.Fatalf("loot[0].host = %q", first.Host)
	}
	if len(res.Sessions) != 2 {
		t.Fatalf("sessions = %+v, want 2", res.Sessions)
	}
	if res.Sessions[0].Privilege != "admin" {
		t.Fatalf("session[0].privilege = %q, want admin from (Pwn3d!)", res.Sessions[0].Privilege)
	}
	if res.Sessions[0].Proto != "smb" || res.Sessions[0].Port != 445 {
		t.Fatalf("session[0] = %+v", res.Sessions[0])
	}
	if res.Sessions[1].Proto != "ldap" {
		t.Fatalf("session[1].proto = %q", res.Sessions[1].Proto)
	}
	// The failed line is a fact, never a session.
	if len(res.Facts) != 1 || !strings.Contains(res.Facts[0].Summary, "failed") {
		t.Fatalf("facts = %+v, want one failure fact", res.Facts)
	}
}

func TestParseNetExecLogNTLMHash(t *testing.T) {
	log := "SMB 10.0.0.5 445 DC01 [+] corp.local/admin:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
	res := &campaignParseResult{}
	if err := parseNetExecLog(strings.NewReader(log), res); err != nil {
		t.Fatal(err)
	}
	if len(res.Loot) != 1 {
		t.Fatalf("loot = %+v", res.Loot)
	}
	// "hash:hash" is still a secret; the parser keeps it whole and labels the
	// kind by the shape it saw.
	if !strings.Contains(res.Loot[0].Value, "31d6cfe0d16ae931b73c59d7e0c089c0") {
		t.Fatalf("loot value = %q", res.Loot[0].Value)
	}
}

func TestParseSqlmapLog(t *testing.T) {
	out := strings.Join([]string{
		"[12:00:00] [INFO] testing connection to the target URL",
		"GET http://shop.test/product?id=1",
		"[12:00:05] [INFO] GET parameter 'id' is 'MySQL >= 5.0 AND error-based' injectable",
		"Parameter: id (GET)",
		"    Type: boolean-based blind",
		"    Title: AND boolean-based blind - WHERE or HAVING clause",
		"    Payload: id=1 AND 1234=1234",
		"    Type: error-based",
		"back-end DBMS: MySQL >= 5.0",
	}, "\n")
	res := &campaignParseResult{}
	if err := parseSqlmapLog(strings.NewReader(out), res); err != nil {
		t.Fatal(err)
	}
	if len(res.Facts) != 1 {
		t.Fatalf("facts = %+v, want one injection fact", res.Facts)
	}
	f := res.Facts[0]
	if !strings.Contains(f.Summary, "id") || !strings.Contains(f.Summary, "shop.test") {
		t.Fatalf("fact summary = %q", f.Summary)
	}
	if len(res.Entities) != 1 || res.Entities[0].Key != "host:shop.test" {
		t.Fatalf("entities = %+v", res.Entities)
	}
	if res.Entities[0].Props["dbms"] != "MySQL >= 5.0" {
		t.Fatalf("dbms prop = %v", res.Entities[0].Props["dbms"])
	}
	// A parser never reports a finding.
	if len(res.Loot) != 0 || len(res.Sessions) != 0 {
		t.Fatalf("sqlmap must not produce loot/sessions: %+v %+v", res.Loot, res.Sessions)
	}
}

func TestParseHashcatPot(t *testing.T) {
	pot := "# comment\n5f4dcc3b5aa765d61d8327deb882cf99:password\nnot-a-pot-line\n"
	res := &campaignParseResult{}
	if err := parseHashcatPot(strings.NewReader(pot), res); err != nil {
		t.Fatal(err)
	}
	if len(res.Loot) != 1 || res.Loot[0].Value != "password" || res.Loot[0].Kind != "password" {
		t.Fatalf("loot = %+v", res.Loot)
	}
	if res.Skipped != 1 {
		t.Fatalf("skipped = %d, want 1", res.Skipped)
	}
}

func TestParseCertipyLogESC(t *testing.T) {
	out := strings.Join([]string{
		"Certificate Authorities",
		"  CA Name : CORP-CA",
		"Template Name : VulnTemplate",
		"    ESC1 : Enrollee supplies subject and template allows client authentication",
		"Template Name : SafeTemplate",
	}, "\n")
	res := &campaignParseResult{}
	if err := parseCertipyLog(strings.NewReader(out), res); err != nil {
		t.Fatal(err)
	}
	if len(res.Entities) != 2 {
		t.Fatalf("entities = %+v", res.Entities)
	}
	if res.Entities[0].Props["esc"] != "ESC1" {
		t.Fatalf("esc prop = %v", res.Entities[0].Props["esc"])
	}
	if len(res.Facts) != 1 {
		t.Fatalf("facts = %+v, want one fact for the ESC template", res.Facts)
	}
}

func TestParseBloodHoundJSON(t *testing.T) {
	export := `{"data":[
      {"ObjectType":"User","Properties":{"name":"svc_sql","domain":"CORP.LOCAL","enabled":true,"serviceprincipalnames":["MSSQLSvc/db01:1433"]}},
      {"ObjectType":"Computer","Properties":{"name":"DC01.CORP.LOCAL","domain":"CORP.LOCAL"}}
    ]}`
	res := &campaignParseResult{}
	if err := parseBloodHoundJSON(strings.NewReader(export), res); err != nil {
		t.Fatal(err)
	}
	if len(res.Entities) != 2 {
		t.Fatalf("entities = %+v", res.Entities)
	}
	user := res.Entities[0]
	if user.Kind != "identity" || user.Props["kerberoastable"] != true {
		t.Fatalf("user entity = %+v", user)
	}
	comp := res.Entities[1]
	if comp.Kind != "host" || comp.Key != "host:dc01" {
		t.Fatalf("computer entity = %+v", comp)
	}
}

func TestCampaignParseResultCap(t *testing.T) {
	res := &campaignParseResult{}
	for i := 0; i < campaignParseMax+10; i++ {
		if res.full() {
			break
		}
		res.Loot = append(res.Loot, campaignLootItem{Kind: "password", Value: "x"})
	}
	if !res.Truncated {
		t.Fatal("result past the cap must be marked truncated")
	}
}

func TestParseLdapLDIF(t *testing.T) {
	ldif := strings.Join([]string{
		"# extended LDIF",
		"",
		"dn: CN=Alice Smith,OU=Staff,DC=corp,DC=local",
		"objectClass: user",
		"sAMAccountName: alice",
		"description: Finance",
		"memberOf: CN=Domain Admins,CN=Users,DC=corp,DC=local",
		"",
		"dn: CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
		"objectClass: computer",
		"dNSHostName: DC01.corp.local",
		"operatingSystem: Windows Server 2019",
		"",
		"dn: CN=svc_sql,OU=Service,DC=corp,DC=local",
		"sAMAccountName: svc_sql",
		"servicePrincipalName: MSSQLSvc/sql01.corp.local:1433",
		"",
	}, "\n")
	res := &campaignParseResult{}
	if err := parseLdapLDIF(strings.NewReader(ldif), res); err != nil {
		t.Fatal(err)
	}
	if len(res.Entities) != 3 {
		t.Fatalf("entities = %+v, want 3", res.Entities)
	}
	var alice, dc, svc bool
	for _, e := range res.Entities {
		switch e.Key {
		case "id:alice":
			alice = e.Kind == "identity"
		case "host:dc01.corp.local":
			dc = e.Kind == "host"
		case "id:svc_sql":
			svc = e.Props["kerberoastable"] == true
		}
	}
	if !alice || !dc || !svc {
		t.Fatalf("parsed entities incomplete: %+v", res.Entities)
	}
	if len(res.Facts) != 1 || !strings.Contains(res.Facts[0].Summary, "2 user") {
		t.Fatalf("facts = %+v", res.Facts)
	}
}
