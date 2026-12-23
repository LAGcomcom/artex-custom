package flowengine

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
)

type Executor interface {
	Execute(ctx context.Context, step Step, vars map[string]string) (Result, error)
}

type ProgramSpec struct {
	Name             string
	Path             string
	AllowedExitCodes []int
	// Env lists the names to inherit. An empty list inherits the environment.
	Env []string
}

type Generator interface {
	Generate(ctx context.Context, input map[string]any, vars map[string]string) ([]Artifact, error)
}

type Registry struct {
	mu         sync.RWMutex
	executors  map[string]Executor
	programs   map[string]ProgramSpec
	generators map[string]Generator
}

func NewRegistry() *Registry { return &Registry{} }

func (r *Registry) RegisterExecutor(kind string, executor Executor) error {
	if isNil(executor) {
		return fmt.Errorf("executor for kind %q is nil", kind)
	}
	return registerEntry(&r.mu, &r.executors, "kind", kind, executor)
}

func (r *Registry) RegisterProgram(spec ProgramSpec) error {
	if strings.TrimSpace(spec.Name) == "" {
		return fmt.Errorf("program name is empty")
	}
	if strings.TrimSpace(spec.Path) == "" {
		return fmt.Errorf("path for program %q is empty", spec.Name)
	}
	path, err := exec.LookPath(spec.Path)
	if err != nil {
		return fmt.Errorf("resolve program %q: %w", spec.Name, err)
	}
	spec.Path, err = filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve absolute path for program %q: %w", spec.Name, err)
	}
	spec = cloneProgramSpec(spec)
	if len(spec.AllowedExitCodes) == 0 {
		spec.AllowedExitCodes = []int{0}
	}
	return registerEntry(&r.mu, &r.programs, "program", spec.Name, spec)
}

func (r *Registry) RegisterGenerator(name string, generator Generator) error {
	if isNil(generator) {
		return fmt.Errorf("generator %q is nil", name)
	}
	return registerEntry(&r.mu, &r.generators, "generator", name, generator)
}

func (r *Registry) LookupExecutor(kind string) (Executor, error) {
	return lookupEntry(&r.mu, &r.executors, "kind", kind)
}

func (r *Registry) LookupProgram(name string) (ProgramSpec, error) {
	spec, err := lookupEntry(&r.mu, &r.programs, "program", name)
	return cloneProgramSpec(spec), err
}

func (r *Registry) LookupGenerator(name string) (Generator, error) {
	return lookupEntry(&r.mu, &r.generators, "generator", name)
}

func cloneProgramSpec(spec ProgramSpec) ProgramSpec {
	spec.AllowedExitCodes = slices.Clone(spec.AllowedExitCodes)
	spec.Env = slices.Clone(spec.Env)
	return spec
}

func registerEntry[T any](mu *sync.RWMutex, entries *map[string]T, label, name string, value T) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("%s name is empty", label)
	}
	mu.Lock()
	defer mu.Unlock()
	if _, exists := (*entries)[name]; exists {
		return fmt.Errorf("%s %q is already registered", label, name)
	}
	if *entries == nil {
		*entries = make(map[string]T)
	}
	(*entries)[name] = value
	return nil
}

func lookupEntry[T any](mu *sync.RWMutex, entries *map[string]T, label, name string) (T, error) {
	mu.RLock()
	defer mu.RUnlock()
	value, exists := (*entries)[name]
	if !exists {
		return value, fmt.Errorf("unknown %s %q", label, name)
	}
	return value, nil
}

func isNil(value any) bool {
	if value == nil {
		return true
	}
	switch v := reflect.ValueOf(value); v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}
