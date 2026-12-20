package server

import (
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestSplitFofaHost(t *testing.T) {
	cases := []struct {
		in                     string
		scheme, hostname, port string
	}{
		{"https://example.com", "https", "example.com", ""},
		{"http://example.com:8080/path", "http", "example.com", "8080"},
		{"example.com:443", "", "example.com", "443"},
		{"1.2.3.4:8443", "", "1.2.3.4", "8443"},
		{"example.com", "", "example.com", ""},
		{"", "", "", ""},
	}
	for _, c := range cases {
		scheme, host, port := splitFofaHost(c.in)
		if scheme != c.scheme || host != c.hostname || port != c.port {
			t.Errorf("splitFofaHost(%q) = (%q,%q,%q), want (%q,%q,%q)", c.in, scheme, host, port, c.scheme, c.hostname, c.port)
		}
	}
}

func TestBuildFofaURL(t *testing.T) {
	cases := []struct {
		scheme, protocol, host, port, want string
	}{
		{"https", "https", "example.com", "443", "https://example.com"},
		{"http", "http", "example.com", "80", "http://example.com"},
		{"", "http", "example.com", "8080", "http://example.com:8080"},
		{"", "", "example.com", "443", "https://example.com"},
		{"", "", "example.com", "22", "http://example.com:22"},
		{"", "", "", "443", ""},
	}
	for _, c := range cases {
		if got := buildFofaURL(c.scheme, c.protocol, c.host, c.port); got != c.want {
			t.Errorf("buildFofaURL(%q,%q,%q,%q) = %q, want %q", c.scheme, c.protocol, c.host, c.port, got, c.want)
		}
	}
}

func TestRowToFofaRow(t *testing.T) {
	row := []string{"https://example.com:8443", "1.2.3.4", "8443", "https", "example.com", "Login", "nginx", "ICP"}
	got := rowToFofaRow(row)
	if got.Host != row[0] || got.IP != "1.2.3.4" || got.Port != "8443" || got.Protocol != "https" ||
		got.Domain != "example.com" || got.Title != "Login" || got.Server != "nginx" {
		t.Fatalf("rowToFofaRow = %+v", got)
	}
	// A short row must not panic; missing fields stay empty.
	short := rowToFofaRow([]string{"example.com"})
	if short.Host != "example.com" || short.IP != "" || short.Port != "" {
		t.Fatalf("short row = %+v", short)
	}
}

// fofaIngest maps one FOFA row onto the same AssetStore upserts ScopeSentry
// uses, and the imported ids become the frozen collection membership.
func TestFofaIngestFreezesCollection(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer pg.Close()
	as := pg.Assets()

	suffix := time.Now().UnixNano()
	host := fmt.Sprintf("fofa-%d.example.com", suffix)
	row := []string{"https://" + host + ":8443", "203.0.113.77", "8443", "https", "example.com", "Login", "nginx", "ICP"}
	synced := map[string]int{"service": 0, "ip": 0, "subdomain": 0, "domain": 0}
	ids, errs := fofaIngest(as, row, synced)
	if len(errs) > 0 {
		t.Fatalf("fofaIngest: %v", errs)
	}
	if len(ids) < 3 {
		t.Fatalf("want ip + root domain + subdomain + service ids, got %v", ids)
	}
	if synced["ip"] == 0 || synced["domain"] == 0 || synced["subdomain"] == 0 || synced["service"] == 0 {
		t.Fatalf("sync counters = %v, want every type once", synced)
	}

	cid, _, err := pg.UpsertCollection(fmt.Sprintf("fofa test %d", suffix), `app="test"`, "fofa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.DeleteCollection(cid)
		for _, id := range ids {
			_, _ = pg.Exec(`DELETE FROM assets WHERE id=$1`, id)
		}
	})
	if err := pg.AddCollectionMembers(cid, ids); err != nil {
		t.Fatal(err)
	}
	c, err := pg.GetCollection(cid)
	if err != nil || c == nil {
		t.Fatalf("get collection: %v %v", c, err)
	}
	if c.MemberCount == 0 || c.MemberCount > len(ids) {
		t.Fatalf("member count = %d, ids = %d", c.MemberCount, len(ids))
	}
}
