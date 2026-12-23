package flowengine

import "time"

type Step struct {
	ID        string            `json:"id"`
	Name      string            `json:"name,omitempty"`
	Kind      string            `json:"kind"`
	Program   string            `json:"program,omitempty"`
	Args      []string          `json:"args,omitempty"`
	Generator string            `json:"generator,omitempty"`
	Script    string            `json:"script,omitempty"`
	Input     map[string]any    `json:"input,omitempty"`
	TimeoutMS int               `json:"timeout_ms,omitempty"`
	Retries   int               `json:"retries,omitempty"`
	Assert    []Assertion       `json:"assert,omitempty"`
	Extract   map[string]string `json:"extract,omitempty"`
	Next      string            `json:"next,omitempty"`
	OnFailure string            `json:"on_failure,omitempty"`
}

type Assertion struct {
	Type  string `json:"type"`
	Field string `json:"field,omitempty"`
	Value string `json:"value,omitempty"`
}

type Result struct {
	OK        bool              `json:"ok"`
	ExitCode  int               `json:"exit_code"`
	Stdout    string            `json:"stdout,omitempty"`
	Stderr    string            `json:"stderr,omitempty"`
	Artifacts []string          `json:"artifacts,omitempty"`
	Values    map[string]string `json:"values,omitempty"`
	Truncated bool              `json:"truncated,omitempty"`
	Err       string            `json:"err,omitempty"`
}

type Flow struct {
	ID    string `json:"id"`
	Steps []Step `json:"steps"`
}

type StepResult struct {
	StepID     string    `json:"step_id"`
	Attempt    int       `json:"attempt"`
	Result     Result    `json:"result"`
	StartedAt  time.Time `json:"started_at"`
	DurationMS int64     `json:"duration_ms"`
	Next       string    `json:"next,omitempty"`
	Warnings   []string  `json:"warnings,omitempty"`
}

type RunState struct {
	RunID   string            `json:"run_id"`
	FlowID  string            `json:"flow_id"`
	Vars    map[string]string `json:"vars,omitempty"`
	Steps   []StepResult      `json:"steps,omitempty"`
	Status  string            `json:"status"`
	Message string            `json:"message,omitempty"`
}

type Artifact struct {
	Name string
	Path string
	Data []byte
}
