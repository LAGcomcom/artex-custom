package db

import (
	"context"
	"strings"
	"testing"
)

// The campaign read paths are metadata-first: a planner prompt must not decrypt
// every loot value or pivot proxy on the way to printing "secret stored", and a
// read must stay bounded. These tests pin the metadata contract and the paging.

func TestLootListOptionsMetadataOmitsValue(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.Loot(taskID)
	if _, err := store.Upsert(ctx, TaskLootInput{Kind: "password", Host: "h1", Username: "u", Value: "s3cret"}); err != nil {
		t.Fatal(err)
	}
	meta, err := store.ListOptions(ctx, TaskLootListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(meta) != 1 {
		t.Fatalf("meta = %d entries, want 1", len(meta))
	}
	if meta[0].Value != "" {
		t.Fatalf("metadata read carried the value: %q", meta[0].Value)
	}
	if !meta[0].ValueSet {
		t.Fatalf("metadata read lost value_set: %+v", meta[0])
	}
	// The compatibility wrapper still decrypts.
	full, err := store.List(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(full) != 1 || full[0].Value != "s3cret" {
		t.Fatalf("List did not decrypt: %+v", full)
	}
}

func TestLootListOptionsLimitAndCount(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.Loot(taskID)
	for _, v := range []string{"a", "b", "c"} {
		if _, err := store.Upsert(ctx, TaskLootInput{Kind: "token", Host: "h", Value: v}); err != nil {
			t.Fatal(err)
		}
	}
	page, err := store.ListOptions(ctx, TaskLootListOptions{Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 2 {
		t.Fatalf("page = %d, want 2", len(page))
	}
	total, err := store.Count(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 {
		t.Fatalf("count = %d, want 3", total)
	}
	byKind, err := store.Count(ctx, "token", "")
	if err != nil || byKind != 3 {
		t.Fatalf("count(token) = %d, %v", byKind, err)
	}
}

func TestPivotListOptionsMetadataOmitsProxy(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.Pivots(taskID)
	p, err := store.Upsert(ctx, TaskPivotInput{
		FromHost: "10.0.0.5", ToCIDR: "10.0.1.0/24", Method: "socks",
		Proxy: "socks5://user:pass@10.0.0.5:1080",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p.ProxySet {
		t.Fatalf("upsert lost proxy_set: %+v", p)
	}
	meta, err := store.ListOptions(ctx, TaskPivotListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(meta) != 1 || meta[0].Proxy != "" || !meta[0].ProxySet {
		t.Fatalf("metadata pivot = %+v", meta)
	}
	if total, err := store.Count(ctx, "active"); err != nil || total != 1 {
		t.Fatalf("count(active) = %d, %v", total, err)
	}
	got, err := store.Get(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Proxy != "socks5://user:pass@10.0.0.5:1080" {
		t.Fatalf("Get did not decrypt: %+v", got)
	}
}

func TestAuthzSummaryCapsDifferentAndKeepsTotal(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.AuthzMatrix(taskID)
	for i := 0; i < 25; i++ {
		if _, err := store.Record(ctx, TaskAuthzInput{
			Identity: "u" + strconvItoa(i), Method: "GET",
			URL: "https://app.test/api/x/" + strconvItoa(i), Status: 200, Verdict: "different",
		}); err != nil {
			t.Fatal(err)
		}
	}
	sum, err := store.Summary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != 25 {
		t.Fatalf("total = %d, want 25", sum.Total)
	}
	if len(sum.Different) != authzSummaryLeads {
		t.Fatalf("different = %d, want %d", len(sum.Different), authzSummaryLeads)
	}
}

func strconvItoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func TestSessionPortZeroNormalizesToDefault(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.Sessions(taskID)
	first, err := store.Upsert(ctx, TaskSessionInput{Proto: "smb", Host: "10.0.0.9", Identity: "corp\\u"})
	if err != nil {
		t.Fatal(err)
	}
	if first.Port != 445 {
		t.Fatalf("port = %d, want 445", first.Port)
	}
	second, err := store.Upsert(ctx, TaskSessionInput{Proto: "smb", Host: "10.0.0.9", Port: 445, Identity: "corp\\u"})
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID {
		t.Fatalf("port 0 and port 445 produced two rows: %d != %d", second.ID, first.ID)
	}
	// shell has no default: 0 stays 0 and is not a second protocol port.
	sh, err := store.Upsert(ctx, TaskSessionInput{Proto: "shell", Host: "10.0.0.9", Identity: "u"})
	if err != nil {
		t.Fatal(err)
	}
	if sh.Port != 0 {
		t.Fatalf("shell port = %d, want 0", sh.Port)
	}
	// has_shell is derived from the handle, not from status=open.
	if first.HasShell {
		t.Fatalf("session without shell_session_id reported has_shell: %+v", first)
	}
	withShell, err := store.Upsert(ctx, TaskSessionInput{Proto: "smb", Host: "10.0.0.9", Identity: "corp\\u", ShellSessionID: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	if !withShell.HasShell {
		t.Fatalf("session with shell_session_id did not report has_shell: %+v", withShell)
	}
}

func TestEvidenceCountByProto(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.ProtocolEvidence(taskID)
	for i, proto := range []string{"smb", "smb", "ldap"} {
		if _, err := store.Record(ctx, ProtocolEvidenceInput{
			Proto: proto, Host: "10.0.0.5", Tool: "netexec", Command: "netexec smb 10.0.0.5 -u u -p p",
			Transcript: "x-" + proto + "-" + strconvItoa(i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	counts, err := store.CountByProto(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if counts["smb"] != 2 || counts["ldap"] != 1 {
		t.Fatalf("counts = %+v", counts)
	}
	page, err := store.ListLimit(ctx, "", false, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 1 {
		t.Fatalf("limit ignored: %d", len(page))
	}
}

func TestHTTPIdentityListMetaDoesNotReadMaterial(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.HTTPIdentities(taskID)
	if _, err := store.Upsert(ctx, HTTPIdentityInput{
		Name: "alice", BaseURL: "https://app.test", Headers: map[string]string{"Authorization": "Bearer tok"},
	}); err != nil {
		t.Fatal(err)
	}
	meta, err := store.ListMeta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(meta) != 1 || meta[0].Name != "alice" || meta[0].BaseURL != "https://app.test" {
		t.Fatalf("meta = %+v", meta)
	}
	if len(meta[0].Headers) != 0 || len(meta[0].Cookies) != 0 {
		t.Fatalf("ListMeta returned material: %+v", meta[0])
	}
}

func TestSessionGetScopedToTask(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	s, err := d.Sessions(taskID).Upsert(ctx, TaskSessionInput{Proto: "ssh", Host: "h", Identity: "u"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := d.Sessions(taskID).Get(ctx, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != s.ID || got.Port != 22 {
		t.Fatalf("get = %+v", got)
	}
	if _, err := d.Sessions(taskID+1).Get(ctx, s.ID); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("cross-task get: %v", err)
	}
}
