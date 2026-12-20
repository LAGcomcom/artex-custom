package db

import (
	"context"
	"testing"
)

func TestNormalizeHTTPIdentityBaseURL(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"   ", "", false},
		{"https://A.TEST", "https://a.test", false},
		{"https://A.TEST:443/", "https://a.test", false},
		{"http://a.test:80/path/", "http://a.test", false},
		{"https://a.test:8443/api/v1", "https://a.test:8443", false},
		{"https://a.test/path/?q=1#frag", "https://a.test", false},
		{"http://[::1]:80/x", "http://[::1]", false},
		{"a.test", "", true},
		{"ftp://a.test", "", true},
		{"https://", "", true},
		{"https://user:pass@a.test", "", true},
	}
	for _, c := range cases {
		got, err := normalizeHTTPIdentityBaseURL(c.in)
		if c.wantErr {
			if err == nil {
				t.Fatalf("normalizeHTTPIdentityBaseURL(%q) = %q, want error", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("normalizeHTTPIdentityBaseURL(%q): %v", c.in, err)
		}
		if got != c.want {
			t.Fatalf("normalizeHTTPIdentityBaseURL(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// ListMeta must work from metadata only: a corrupt material blob breaks List
// (it decrypts) but not ListMeta (it never selects material).
func TestHTTPIdentityListMetaSkipsMaterial(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.HTTPIdentities(taskID)
	if _, err := store.Upsert(ctx, HTTPIdentityInput{
		Name: "user_a", BaseURL: "https://A.TEST:443/",
		Headers: map[string]string{"Authorization": "Bearer secret"},
		Cookies: map[string]string{"session": "s"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_http_identities SET material='not-a-sealed-value' WHERE task_id=$1 AND name=$2`, taskID, "user_a"); err != nil {
		t.Fatal(err)
	}
	meta, err := store.ListMeta(ctx)
	if err != nil {
		t.Fatalf("ListMeta read material: %v", err)
	}
	if len(meta) != 1 || meta[0].Name != "user_a" || meta[0].BaseURL != "https://a.test" {
		t.Fatalf("ListMeta = %+v", meta)
	}
	if meta[0].Headers != nil || meta[0].Cookies != nil {
		t.Fatalf("ListMeta returned material: %+v", meta[0])
	}
	if _, err := store.List(ctx); err == nil {
		t.Fatal("List unexpectedly decrypted a corrupt material blob")
	}
}
