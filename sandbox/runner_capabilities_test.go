package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type capsFakeBackend struct {
	*fakeBackend
	caps WorkerCapabilities
}

func (b *capsFakeBackend) ProbeCapabilities(context.Context, bool) (WorkerCapabilities, error) {
	return b.caps, nil
}

func TestRunnerCapabilitiesEndpoint(t *testing.T) {
	fb := &capsFakeBackend{fakeBackend: newFakeBackend(), caps: WorkerCapabilities{Known: true, Commands: map[string]bool{"curl": true}}}
	rs, err := NewRunnerServer("tok-cap-test", "test", fb)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/capabilities", nil)
	req.Header.Set("Authorization", "Bearer tok-cap-test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var got WorkerCapabilities
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if !got.Known || !got.Commands["curl"] {
		t.Fatalf("capabilities not returned: %+v", got)
	}
}
