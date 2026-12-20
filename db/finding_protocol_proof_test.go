package db

import (
	"context"
	"testing"
)

// A finding whose impact was demonstrated over a non-HTTP protocol must be able
// to close a goal the same way an HTTP finding does: by citing a bound capture
// whose host matches the finding's asset, with role=proof. Anything weaker
// (supporting-only, host mismatch, no asset) fails closed.

func protocolProofFixture(t *testing.T) (*DB, int64, int64, int64) {
	t.Helper()
	d, taskID := campaignFixture(t)
	ctx := context.Background()

	// An asset the finding is anchored to, and the host its evidence must match.
	assetID, err := d.Assets().UpsertIP(UpsertIPReq{IP: "10.0.0.5", TaskID: taskID})
	if err != nil {
		t.Skipf("asset fixture: %v", err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM assets WHERE id = $1`, assetID) })

	var findingID int64
	if err := d.QueryRow(`
		INSERT INTO findings (task_id, vulnclass, name, severity, status, asset_ids)
		VALUES ($1, 'smb_access', 'smb foothold', 'high', 'confirmed', $2::jsonb)
		RETURNING id`, taskID, "["+itoa(assetID)+"]").Scan(&findingID); err != nil {
		t.Skipf("findings fixture: %v", err)
	}

	ev, err := d.ProtocolEvidence(taskID).Record(ctx, ProtocolEvidenceInput{
		Proto: "smb", Host: "10.0.0.5", Port: 445, Tool: "netexec",
		Command: "netexec smb 10.0.0.5 -u svc -p pass", Transcript: "[+] corp\\svc:pass (Pwn3d!)",
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, taskID, findingID, ev.ID
}

func TestVerifyFindingProofViaProtocolEvidence(t *testing.T) {
	d, taskID, findingID, evidenceID := protocolProofFixture(t)
	ctx := context.Background()
	store := d.ProtocolEvidence(taskID)

	// Supporting-only does not prove: the report would be citing context.
	if err := store.Bind(ctx, findingID, evidenceID, "supporting", ""); err != nil {
		t.Fatal(err)
	}
	hosts := map[string]bool{"10.0.0.5": true}
	if matched, reason := d.Exploration(0).matchProtocolEvidence(ctx, findingID, func(h string) bool { return hosts[h] }); len(matched) != 0 || reason == "" {
		t.Fatalf("supporting-only must not prove: matched=%v reason=%q", matched, reason)
	}

	// Bind as proof and verify through the same matcher prove_goal uses.
	if err := store.Bind(ctx, findingID, evidenceID, "proof", "the [+] line proves the credential"); err != nil {
		t.Fatal(err)
	}
	matched, reason := d.Exploration(0).matchProtocolEvidence(ctx, findingID, func(h string) bool { return hosts[h] })
	if len(matched) != 1 || matched[0] != evidenceID {
		t.Fatalf("matched = %v reason = %q, want the proof capture", matched, reason)
	}

	// A host outside the finding's assets does not prove it.
	matched, reason = d.Exploration(0).matchProtocolEvidence(ctx, findingID, func(h string) bool { return h == "10.9.9.9" })
	if len(matched) != 0 || reason == "" {
		t.Fatalf("host mismatch must not prove: matched=%v reason=%q", matched, reason)
	}
}
