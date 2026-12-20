package agent

import (
	"strings"
	"testing"
)

func TestDetectCSRFToken(t *testing.T) {
	cases := []struct {
		name, page, want, wantName, wantValue string
	}{
		{
			name:     "hidden input",
			page:     `<form><input type="hidden" name="csrf_token" value="abc123"><input name="user"></form>`,
			wantName: "csrf_token", wantValue: "abc123",
		},
		{
			name:     "attribute order reversed",
			page:     `<input value="xyz" name="_token" type="hidden">`,
			wantName: "_token", wantValue: "xyz",
		},
		{
			name:     "explicit field wins",
			page:     `<input type="hidden" name="csrf" value="one"><input type="hidden" name="authenticity_token" value="two">`,
			want:     "authenticity_token",
			wantName: "authenticity_token", wantValue: "two",
		},
		{
			name:     "no token",
			page:     `<input name="q" value="search">`,
			wantName: "", wantValue: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			name, value := detectCSRFToken(tc.page, tc.want)
			if name != tc.wantName || value != tc.wantValue {
				t.Fatalf("detectCSRFToken = (%q,%q), want (%q,%q)", name, value, tc.wantName, tc.wantValue)
			}
		})
	}
}

func TestNormalizeLoginIdentity(t *testing.T) {
	for _, ok := range []string{"user_a", "admin", "role-1", "a.b"} {
		if _, err := normalizeLoginIdentity(ok); err != nil {
			t.Fatalf("normalizeLoginIdentity(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "has space", "../x", strings.Repeat("a", 65)} {
		if _, err := normalizeLoginIdentity(bad); err == nil {
			t.Fatalf("normalizeLoginIdentity(%q) accepted", bad)
		}
	}
}
func TestJSONTokenAt(t *testing.T) {
	body := []byte(`{"data":{"access_token":"tok-123","expires":3600},"token":"top"}`)
	if got, ok := jsonTokenAt(body, "data.access_token"); !ok || got != "tok-123" {
		t.Fatalf("data.access_token = %q,%v", got, ok)
	}
	if got, ok := jsonTokenAt(body, "token"); !ok || got != "top" {
		t.Fatalf("token = %q,%v", got, ok)
	}
	if _, ok := jsonTokenAt(body, "missing.path"); ok {
		t.Fatal("missing path reported found")
	}
	if _, ok := jsonTokenAt([]byte("not json"), "token"); ok {
		t.Fatal("invalid JSON reported found")
	}
}
