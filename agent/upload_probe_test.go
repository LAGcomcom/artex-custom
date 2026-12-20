package agent

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestUploadProbeVariantsAndVerify(t *testing.T) {
	type stored struct {
		filename    string
		contentType string
		body        string
	}
	var mu sync.Mutex
	files := map[string]stored{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/verify/") {
			name := strings.TrimPrefix(r.URL.Path, "/verify/")
			mu.Lock()
			f, ok := files[name]
			mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, f.body)
			return
		}
		if err := r.ParseMultipartForm(8 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer file.Close()
		data, _ := io.ReadAll(file)
		mu.Lock()
		files[header.Filename] = stored{filename: header.Filename, contentType: header.Header.Get("Content-Type"), body: string(data)}
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"stored":"http://%s/files/%s"}`, r.Host, header.Filename)
	}))
	defer srv.Close()

	out := callWebTool(t, NewToolSet(nil, "").uploadProbe(), map[string]any{
		"url": srv.URL + "/upload", "variants": []string{"plain", "double_ext", "mime_spoof"},
		"verify_url": srv.URL + "/verify/{filename}",
	})
	uploads := out["uploads"].([]any)
	if len(uploads) != 3 {
		t.Fatalf("uploads = %d, want 3", len(uploads))
	}
	wantFiles := map[string]string{"plain": "artex_probe.txt", "double_ext": "artex_probe.php.jpg", "mime_spoof": "artex_probe.php"}
	for _, raw := range uploads {
		item := raw.(map[string]any)
		name := item["variant"].(string)
		if item["status"].(float64) != http.StatusCreated {
			t.Errorf("%s status = %v, want 201", name, item["status"])
		}
		if item["filename"].(string) != wantFiles[name] {
			t.Errorf("%s filename = %v, want %s", name, item["filename"], wantFiles[name])
		}
		verify, ok := item["verify"].(map[string]any)
		if !ok || verify["marker_found"] != true {
			t.Errorf("%s verify = %#v, want marker_found", name, item["verify"])
		}
		if urls := item["candidate_urls"].([]any); len(urls) == 0 {
			t.Errorf("%s has no candidate URL", name)
		}
	}
}

func TestUploadProbeSafeBase(t *testing.T) {
	if got := uploadProbeSafeBase("../../etc/passwd"); strings.ContainsAny(got, "/\\") {
		t.Fatalf("safe base = %q", got)
	}
}

func TestUploadProbeRegisteredOnWorker(t *testing.T) {
	names := map[string]bool{}
	for _, tool := range NewToolSet(nil, "").WorkerTools() {
		names[tool.Name()] = true
	}
	if !names["upload_probe"] {
		t.Fatal("WorkerTools missing upload_probe")
	}
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == "upload_probe" {
			return
		}
	}
	t.Fatal("BuiltinToolSeeds missing upload_probe")
}
