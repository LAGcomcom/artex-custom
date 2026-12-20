package report

import (
	"strings"
	"testing"
)

// Protocol evidence in the report: a finding whose impact was demonstrated over
// SMB/LDAP/Kerberos must show the capture that proves it, and the transcript body
// is never printed -- a transcript can carry a bind password and the report
// leaves the task on export.

func TestProtocolEvidenceSection(t *testing.T) {
	c := &Campaign{
		ProtocolEvidence: []ProtocolEvidenceLine{
			{
				Proto: "smb", Host: "10.0.0.5", Port: 445, Tool: "netexec",
				Command: "netexec smb 10.0.0.5 -u svc -p pass",
			},
		},
	}
	md := Markdown(Input{Title: "t", Goal: "g", Campaign: c})
	for _, want := range []string{
		"### Protocol evidence (1)",
		"SMB 10.0.0.5:445",
		"netexec",
		"netexec smb 10.0.0.5 -u svc -p pass",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("report missing %q\n%s", want, md)
		}
	}
	if strings.Contains(md, "Pwn3d") {
		t.Fatal("the report printed a transcript body")
	}
}
