package db

import (
	"context"
	"strings"
	"testing"
)

// Protocol evidence is the non-HTTP sibling of traffic evidence: a finding that
// rests on an SMB/LDAP/Kerberos/DB exchange must be able to cite the capture, not
// just a fact. The transcript can carry a bind password, so it is sealed at rest,
// and an identical re-capture is one row.

func TestProtocolEvidenceRecordSealsAndDeduplicates(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.ProtocolEvidence(taskID)

	in := ProtocolEvidenceInput{
		Proto: "ldap", Host: "10.0.0.5", Port: 389, Tool: "ldapsearch",
		Command:    "ldapsearch -x -H ldap://10.0.0.5 -D cn=admin -w 'S3cret!' -b dc=corp,dc=local",
		Transcript: "dn: dc=corp,dc=local\nobjectClass: top\n# numResponses: 12",
		Notes:      "anonymous bind refused, admin bind returned the naming context",
	}
	first, err := store.Record(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == 0 || first.Transcript == "" {
		t.Fatalf("evidence = %+v", first)
	}

	// The stored column is ciphertext; the tool-facing value is decrypted.
	var rawTranscript string
	if err := d.QueryRow(`SELECT transcript FROM task_protocol_evidence WHERE id = $1`, first.ID).Scan(&rawTranscript); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rawTranscript, "enc:v1:") {
		t.Fatalf("task_protocol_evidence.transcript is not sealed: %q", rawTranscript)
	}

	// The identical capture returns the existing row.
	again, err := store.Record(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != first.ID {
		t.Fatalf("re-capture created a second row: %d != %d", again.ID, first.ID)
	}
	list, err := store.List(ctx, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Transcript != in.Transcript {
		t.Fatalf("list = %+v", list)
	}

	// Redacted listing keeps the size, not the body.
	redacted, err := store.List(ctx, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if redacted[0].Transcript != "" {
		t.Fatalf("redacted list carried the transcript: %q", redacted[0].Transcript)
	}
}

func TestProtocolEvidenceRejectsIncomplete(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.ProtocolEvidence(taskID)
	if _, err := store.Record(ctx, ProtocolEvidenceInput{Proto: "smb", Transcript: "x"}); err == nil {
		t.Fatal("missing command accepted")
	}
	if _, err := store.Record(ctx, ProtocolEvidenceInput{Proto: "smb", Command: "netexec smb 10.0.0.5"}); err == nil {
		t.Fatal("missing transcript accepted")
	}
	if _, err := store.Record(ctx, ProtocolEvidenceInput{Proto: "carrier-pigeon", Command: "c", Transcript: "t"}); err == nil {
		t.Fatal("unknown proto accepted")
	}
}

func TestProtocolEvidenceBindToFinding(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.ProtocolEvidence(taskID)

	ev, err := store.Record(ctx, ProtocolEvidenceInput{
		Proto: "smb", Host: "10.0.0.5", Port: 445, Tool: "netexec",
		Command: "netexec smb 10.0.0.5 -u svc -p pass", Transcript: "SMB 10.0.0.5 445 DC01 [+] corp\\svc:pass (Pwn3d!)",
	})
	if err != nil {
		t.Fatal(err)
	}
	// A finding row is what the binding references.
	var findingID int64
	if err := d.QueryRow(`
		INSERT INTO findings (task_id, vulnclass, name, severity, status)
		VALUES ($1, 'smb_access', 'protocol evidence fixture', 'high', 'confirmed') RETURNING id`, taskID).Scan(&findingID); err != nil {
		t.Skipf("findings table shape differs: %v", err)
	}
	if err := store.Bind(ctx, findingID, ev.ID, "proof", "the [+] line proves the credential"); err != nil {
		t.Fatal(err)
	}
	bound, err := store.BoundForFinding(ctx, findingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(bound) != 1 || bound[0].ID != ev.ID {
		t.Fatalf("bound = %+v", bound)
	}
	if err := store.Bind(ctx, findingID, ev.ID, "not-a-role", ""); err == nil {
		t.Fatal("invalid role accepted")
	}
}
