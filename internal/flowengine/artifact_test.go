package flowengine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type generatorFunc func(context.Context, map[string]any, map[string]string) ([]Artifact, error)

func (f generatorFunc) Generate(ctx context.Context, input map[string]any, vars map[string]string) ([]Artifact, error) {
	return f(ctx, input, vars)
}

func TestArtifactExecutor(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.txt")
	if err := os.WriteFile(existing, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	registry := NewRegistry()
	if err := registry.RegisterGenerator("generator", generatorFunc(func(ctx context.Context, input map[string]any, vars map[string]string) ([]Artifact, error) {
		if input["content"] != "artifact" || vars["value"] != "artifact" {
			t.Fatalf("input = %v, vars = %v", input, vars)
		}
		return []Artifact{{Path: existing}, {Name: "../generated.txt", Data: []byte("artifact")}, {Data: []byte{}}}, nil
	})); err != nil {
		t.Fatal(err)
	}
	if err := registry.RegisterExecutor("artifact", NewArtifactExecutor(registry, dir)); err != nil {
		t.Fatal(err)
	}
	flow := Flow{ID: "flow", Steps: []Step{{ID: "artifact", Kind: "artifact", Generator: "generator", Input: map[string]any{"content": "${value}"}}}}
	state, err := New(registry, nil).Run(t.Context(), flow, map[string]string{"value": "artifact"})
	if err != nil {
		t.Fatal(err)
	}
	paths := state.Steps[0].Result.Artifacts
	if len(paths) != 3 || paths[0] != existing || filepath.Dir(paths[1]) != dir || !strings.HasSuffix(paths[1], "-generated.txt") {
		t.Fatalf("artifacts = %v", paths)
	}
	data, err := os.ReadFile(paths[1])
	if err != nil || string(data) != "artifact" {
		t.Fatalf("generated artifact = %q, error = %v", data, err)
	}
	data, err = os.ReadFile(paths[2])
	if err != nil || len(data) != 0 {
		t.Fatalf("empty artifact = %q, error = %v", data, err)
	}
}

func TestArtifactExecutorRemovesPartialWrites(t *testing.T) {
	dir := t.TempDir()
	registry := NewRegistry()
	err := registry.RegisterGenerator("generator", generatorFunc(func(context.Context, map[string]any, map[string]string) ([]Artifact, error) {
		return []Artifact{{Data: []byte("first")}, {Name: "invalid"}}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	result, err := NewArtifactExecutor(registry, dir).Execute(t.Context(), Step{Generator: "generator"}, nil)
	if err == nil || result.OK {
		t.Fatalf("result = %+v, error = %v", result, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("remaining files = %v, error = %v", entries, err)
	}
}
