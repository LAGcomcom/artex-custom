package agent

import (
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// toolFinding and toolEvidence are the shared shape new web tools return.
// They are deliberately generic: the model sees a stable JSON object, and
// chain_run can lift Vars into the next step without knowing each tool's
// private output.
type toolFinding struct {
	Title    string         `json:"title"`
	Severity string         `json:"severity"`
	Detail   string         `json:"detail,omitempty"`
	Request  map[string]any `json:"request,omitempty"`
	Response map[string]any `json:"response,omitempty"`
}

type toolEvidence struct {
	Kind     string `json:"kind"`
	Summary  string `json:"summary"`
	Artifact string `json:"artifact,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
}

type toolEnvelope struct {
	OK        bool              `json:"ok"`
	Summary   string            `json:"summary"`
	Findings  []toolFinding     `json:"findings,omitempty"`
	Evidence  []toolEvidence    `json:"evidence,omitempty"`
	Vars      map[string]string `json:"vars,omitempty"`
	Data      map[string]any    `json:"data,omitempty"`
	Artifacts []string          `json:"artifacts,omitempty"`
	Raw       string            `json:"raw,omitempty"`
}

// toolResult serializes the envelope as the tool's only text output. A tool
// that has no result still returns an envelope; callers never parse prose.
func toolResult(e toolEnvelope) (actool.Result, error) {
	b, err := json.Marshal(e)
	if err != nil {
		return actool.Errorf("encode tool result: " + err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// parseToolEnvelope reads a tool's text output back into the envelope. A tool
// that returns plain text is not an envelope; callers keep the text and set
// OK from the tool call itself instead of guessing.
func parseToolEnvelope(text string) (toolEnvelope, bool) {
	var e toolEnvelope
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || trimmed[0] != '{' {
		return e, false
	}
	if err := json.Unmarshal([]byte(trimmed), &e); err != nil {
		return e, false
	}
	// A JSON object without the envelope's summary/ok fields is not ours.
	if e.Summary == "" && e.Findings == nil && e.Evidence == nil && e.Vars == nil && e.Data == nil && e.Artifacts == nil {
		return e, false
	}
	return e, true
}

func toolFindingOrEmpty(title, severity, detail string) toolFinding {
	return toolFinding{
		Title:    strings.TrimSpace(title),
		Severity: strings.TrimSpace(severity),
		Detail:   strings.TrimSpace(detail),
	}
}

func paramArtifacts(paths ...string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return out
}
