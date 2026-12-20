package db

import (
	"context"
	"strconv"
	"strings"
	"testing"
)

func TestNormalizeAttackKey(t *testing.T) {
	cases := []struct {
		kind, in, want string
		ok             bool
	}{
		{AttackKindHost, "host:10.0.0.5", "host:10.0.0.5", true},
		{AttackKindHost, "HOST:DC01.CORP.LOCAL", "host:dc01.corp.local", true},
		{AttackKindService, "svc:10.0.0.5:445/tcp", "svc:10.0.0.5:445/tcp", true},
		{AttackKindIdentity, "id:CORP\\svc_sql", "id:CORP\\svc_sql", true},
		{AttackKindCredential, "cred:7", "cred:7", true},
		{AttackKindSession, "sess:smb:10.0.0.5:svc_sql", "sess:smb:10.0.0.5:svc_sql", true},
		{AttackKindPrivilege, "priv:10.0.0.5:local_admin:svc_sql", "priv:10.0.0.5:local_admin:svc_sql", true},
		{AttackKindPivot, "pivot:10.0.0.5->10.0.1.0/24", "pivot:10.0.0.5->10.0.1.0/24", true},
		{AttackKindHost, "10.0.0.5", "", false},
		{AttackKindCredential, "cred:abc", "", false},
		{AttackKindHost, "host:", "", false},
		{"nonsense", "host:x", "", false},
	}
	for _, c := range cases {
		got, err := NormalizeAttackKey(c.kind, c.in)
		if c.ok && (err != nil || got != c.want) {
			t.Errorf("NormalizeAttackKey(%q,%q)=%q,%v want %q", c.kind, c.in, got, err, c.want)
		}
		if !c.ok && err == nil {
			t.Errorf("NormalizeAttackKey(%q,%q) accepted, want error", c.kind, c.in)
		}
	}
}

func TestAttackPropsRejectSecrets(t *testing.T) {
	if _, err := marshalAttackProps(map[string]any{"username": "svc", "domain": "corp"}); err != nil {
		t.Fatalf("non-secret props rejected: %v", err)
	}
	for _, props := range []map[string]any{
		{"password": "x"},
		{"nested": map[string]any{"api_key": "x"}},
		{"items": []any{map[string]any{"Authorization": "Bearer x"}}},
	} {
		if _, err := marshalAttackProps(props); err == nil || !strings.Contains(err.Error(), "secret") {
			t.Fatalf("marshalAttackProps(%v)=%v, want secret error", props, err)
		}
	}
}

func TestAttackOverviewHasKeyAndByKind(t *testing.T) {
	o := &AttackOverview{Entities: []AttackEntity{
		{Key: "host:10.0.0.5", Kind: AttackKindHost},
		{Key: "cred:7", Kind: AttackKindCredential},
	}}
	if !o.HasKey("host:10.0.0.5") || o.HasKey("host:10.0.0.6") {
		t.Fatalf("HasKey mismatch")
	}
	if got := o.ByKind(AttackKindHost); len(got) != 1 || got[0].Key != "host:10.0.0.5" {
		t.Fatalf("ByKind host = %+v", got)
	}
}

func TestAttackStateUpsertAndOverview(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTask("attack state fixture", "own the host", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM tasks WHERE id = $1`, task.ID)

	store := d.AttackState(task.ID)
	n, m, err := store.Upsert(context.Background(), []AttackEntityInput{
		{Kind: AttackKindHost, Key: "host:10.0.0.5", Label: "DC01"},
		{Kind: AttackKindService, Key: "svc:10.0.0.5:445/tcp", Props: map[string]any{"service": "smb"}},
	}, []AttackEdgeInput{
		{Src: "host:10.0.0.5", Rel: "has_service", Dst: "svc:10.0.0.5:445/tcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || m != 1 {
		t.Fatalf("wrote entities=%d edges=%d, want 2/1", n, m)
	}
	o, err := store.Overview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Entities) != 2 || len(o.Edges) != 1 || o.Counts[AttackKindHost] != 1 {
		t.Fatalf("overview = %+v", o)
	}
	if o.Entities[0].Confidence != "inferred" {
		t.Fatalf("entity without evidence should be inferred, got %q", o.Entities[0].Confidence)
	}

	cred, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{Domain: "corp", Username: "svc_sql", Password: "fixture-pass", Source: "user"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Upsert(context.Background(), []AttackEntityInput{
		{Kind: AttackKindCredential, Key: "cred:" + strconv.FormatInt(cred.ID, 10), CredentialID: &cred.ID, Props: map[string]any{"username": "svc_sql", "domain": "corp"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Upsert(context.Background(), []AttackEntityInput{
		{Kind: AttackKindCredential, Key: "cred:" + strconv.FormatInt(cred.ID, 10), CredentialID: &cred.ID, Props: map[string]any{"password": "x"}},
	}, nil); err == nil {
		t.Fatal("credential entity accepted a password in props")
	}
	if _, _, err := store.Upsert(context.Background(), []AttackEntityInput{
		{Kind: AttackKindCredential, Key: "cred:999", CredentialID: &cred.ID},
	}, nil); err == nil {
		t.Fatal("credential entity accepted a key that does not match credential_id")
	}
}
