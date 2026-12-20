package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestNormalizeOrigin(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"https://a.test", "https://a.test", false},
		{"https://A.TEST:443/path?q=1#frag", "https://a.test", false},
		{"http://A.TEST:80/", "http://a.test", false},
		{"https://a.test:8443/api/v1", "https://a.test:8443", false},
		{"http://a.test:8080", "http://a.test:8080", false},
		{"  https://a.test  ", "https://a.test", false},
		{"http://[::1]:80/x", "http://[::1]", false},
		{"https://[::1]:8443/x", "https://[::1]:8443", false},
		{"https://a.test/api/user/{id}", "https://a.test", false},
		{"a.test/path", "", true},
		{"ftp://a.test", "", true},
		{"https://", "", true},
		{"", "", true},
	}
	for _, c := range cases {
		got, err := normalizeOrigin(c.in)
		if c.wantErr {
			if err == nil {
				t.Fatalf("normalizeOrigin(%q) = %q, want error", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("normalizeOrigin(%q): %v", c.in, err)
		}
		if got != c.want {
			t.Fatalf("normalizeOrigin(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSameOriginNormalizesDefaultPorts(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"https://a.test", "https://a.test:443", true},
		{"http://a.test", "http://a.test:80", true},
		{"https://A.TEST/x", "https://a.test:443/y", true},
		{"https://a.test", "http://a.test", false},
		{"https://a.test", "https://a.test:8443", false},
		{"https://a.test", "https://b.test", false},
		{"not a url", "https://a.test", false},
	}
	for _, c := range cases {
		if got := sameOrigin(c.a, c.b); got != c.want {
			t.Fatalf("sameOrigin(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// An identity saved with base_url=https://a.test must not be usable against
// https://b.test, while the same origin (including an explicit default port)
// still works.
func TestCheckIdentityOriginRejectsCrossOrigin(t *testing.T) {
	err := checkIdentityOrigin("user_a", "https://a.test", "https://b.test/admin")
	if err == nil {
		t.Fatal("cross-origin identity was accepted")
	}
	want := `identity "user_a" is bound to https://a.test, refusing to send it to https://b.test`
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err.Error(), want)
	}
	if err := checkIdentityOrigin("user_a", "https://a.test", "https://a.test/api"); err != nil {
		t.Fatalf("same-origin identity refused: %v", err)
	}
	if err := checkIdentityOrigin("user_a", "https://a.test", "https://a.test:443/api"); err != nil {
		t.Fatalf("default-port normalization failed: %v", err)
	}
	if err := checkIdentityOrigin("user_a", "", "https://b.test/api"); err != nil {
		t.Fatalf("an unbound identity must work anywhere: %v", err)
	}
	if err := checkIdentityOrigin("user_a", "https://a.test", "http://a.test/api"); err == nil {
		t.Fatal("scheme change was accepted")
	}
	if err := checkIdentityOrigin("user_a", "https://a.test", "https://a.test:8443/api"); err == nil {
		t.Fatal("different port was accepted")
	}
}

// authz_sweep records a cross-origin cell as skipped instead of sending the
// identity's cookies to that URL.
func TestAuthzSweepSkipReasonForCrossOriginIdentity(t *testing.T) {
	err := checkIdentityOrigin("user_a", "https://a.test", "https://b.test/api")
	if err == nil {
		t.Fatal("cross-origin identity was accepted")
	}
	reason := authzSweepSkipReason(err)
	if !strings.HasPrefix(reason, "skipped: ") {
		t.Fatalf("skip reason = %q, want a skipped: prefix", reason)
	}
	if !strings.Contains(reason, `identity "user_a" is bound to https://a.test`) {
		t.Fatalf("skip reason lost the binding detail: %q", reason)
	}
	if got := authzSweepSkipReason(nil); got != "" {
		t.Fatalf("nil error produced a skip reason: %q", got)
	}
	same := checkIdentityOrigin("user_a", "https://a.test", "https://a.test:443/api")
	if reason := authzSweepSkipReason(same); reason != "" {
		t.Fatalf("same-origin URL was skipped: %q", reason)
	}
}

func TestResolveWebIdentityForEmptyNamePassesThrough(t *testing.T) {
	tsx := NewToolSet(&db.ExplorationStore{}, "worker-1")
	headers := map[string]string{"X-Test": "1"}
	cookies := map[string]string{"session": "s"}
	gotHeaders, gotCookies, err := tsx.resolveWebIdentityFor(context.Background(), "", "https://b.test", headers, cookies)
	if err != nil {
		t.Fatalf("empty identity: %v", err)
	}
	if gotHeaders["X-Test"] != "1" || gotCookies["session"] != "s" {
		t.Fatalf("passthrough lost material: %v %v", gotHeaders, gotCookies)
	}
}
