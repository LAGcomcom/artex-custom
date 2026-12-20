package db

import (
	"context"
	"strconv"
	"strings"
	"testing"
)

// A named HTTP identity is the session state the Web tools reference by name.
// Its material (Authorization headers, session cookies) must be sealed at rest,
// and a second save must merge rather than drop the previous cookies.
func TestHTTPIdentityUpsertMergesAndSeals(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.HTTPIdentities(taskID)

	first, err := store.Upsert(ctx, HTTPIdentityInput{
		Name: "user_a", BaseURL: "https://app.example.test",
		Headers: map[string]string{"Authorization": "Bearer token-a"},
		Cookies: map[string]string{"session": "sess-1", "csrf": "c-1"},
		Note:    "logged in as alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.Name != "user_a" || first.Headers["Authorization"] != "Bearer token-a" || first.Cookies["session"] != "sess-1" {
		t.Fatalf("identity = %+v", first)
	}

	var raw string
	if err := d.QueryRow(`SELECT material FROM task_http_identities WHERE task_id=$1 AND name='user_a'`, taskID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, secretPrefix) {
		t.Fatalf("material is not sealed: %q", raw)
	}

	// Merge: a refreshed session cookie must not drop the bearer header or csrf.
	if _, err := store.Upsert(ctx, HTTPIdentityInput{
		Name: "user_a", Cookies: map[string]string{"session": "sess-2"},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, "user_a")
	if err != nil {
		t.Fatal(err)
	}
	if got.Cookies["session"] != "sess-2" || got.Cookies["csrf"] != "c-1" || got.Headers["Authorization"] != "Bearer token-a" {
		t.Fatalf("merged identity = %+v", got)
	}
	if got.BaseURL != "https://app.example.test" || got.Note != "logged in as alice" {
		t.Fatalf("metadata lost on merge: %+v", got)
	}

	// Replace: the whole material is swapped.
	rep, err := store.Upsert(ctx, HTTPIdentityInput{
		Name: "user_a", Replace: true,
		Cookies: map[string]string{"session": "sess-3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Headers) != 0 || len(rep.Cookies) != 1 {
		t.Fatalf("replace identity = %+v", rep)
	}

	list, err := store.List(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %v, %v", list, err)
	}
	if err := store.Delete(ctx, "user_a"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, "user_a"); err == nil {
		t.Fatal("deleted identity still readable")
	}
}

func TestHTTPIdentityNameAndCaps(t *testing.T) {
	d, taskID := campaignFixture(t)
	store := d.HTTPIdentities(taskID)
	ctx := context.Background()
	if _, err := store.Upsert(ctx, HTTPIdentityInput{Name: "bad name!"}); err == nil {
		t.Fatal("invalid name accepted")
	}
	tooMany := map[string]string{}
	for i := 0; i < httpIdentityMaxCookies+1; i++ {
		tooMany["cookie"+strconv.Itoa(i)] = "v"
	}
	if _, err := store.Upsert(ctx, HTTPIdentityInput{Name: "too_many", Cookies: tooMany}); err == nil {
		t.Fatal("cookie cap not enforced")
	}
}
