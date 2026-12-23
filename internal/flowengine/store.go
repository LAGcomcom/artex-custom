package flowengine

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
)

type RunStore interface {
	SaveRun(ctx context.Context, state *RunState) error
	LoadRun(ctx context.Context, runID string) (*RunState, error)
}

type MemoryStore struct {
	mu   sync.RWMutex
	runs map[string]*RunState
}

func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

func (s *MemoryStore) SaveRun(ctx context.Context, state *RunState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if state == nil || state.RunID == "" {
		return fmt.Errorf("cannot save a run without an ID")
	}
	snapshot := cloneRunState(state)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runs == nil {
		s.runs = make(map[string]*RunState)
	}
	s.runs[snapshot.RunID] = snapshot
	return nil
}

func (s *MemoryStore) LoadRun(ctx context.Context, runID string) (*RunState, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	snapshot := s.runs[runID]
	s.mu.RUnlock()
	if snapshot == nil {
		return nil, fmt.Errorf("%w: %q", ErrRunNotFound, runID)
	}
	return cloneRunState(snapshot), nil
}

func cloneRunState(state *RunState) *RunState {
	snapshot := *state
	snapshot.Vars = maps.Clone(state.Vars)
	snapshot.Steps = slices.Clone(state.Steps)
	for i := range snapshot.Steps {
		step := &snapshot.Steps[i]
		step.Result = cloneResult(step.Result)
		step.Warnings = slices.Clone(step.Warnings)
	}
	return &snapshot
}

func cloneResult(result Result) Result {
	result.Artifacts = slices.Clone(result.Artifacts)
	result.Values = maps.Clone(result.Values)
	return result
}
