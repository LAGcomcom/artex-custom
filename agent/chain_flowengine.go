package agent

// Local-executor bridges for chain_run. The flowengine package owns process
// execution, artifact generation and browser-script execution; this file only
// adapts a probe to that package and maps the result back to the chain shape.

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/arsenal"
	"github.com/Autumn-27/artex/internal/flowengine"
)

const browserCLIEnv = "ARTEX_PLAYWRIGHT_CLI"

func runCommandProbe(ctx context.Context, p arsenal.Probe, target string, vars map[string]string, timeout time.Duration) (*chainProtocolResult, error) {
	command := flowProbeValue(target, vars, p.Command)
	args := make([]string, 0, len(p.Args))
	for _, arg := range p.Args {
		args = append(args, flowProbeValue(target, vars, arg))
	}

	// In sandbox mode the command belongs to the worker image, not the panel
	// process. Running the flowengine process executor here would look successful
	// on the panel host while the worker toolchain was never touched. Use the
	// runner when it is available; non-sandbox development keeps the local path.
	if SandboxRequired() {
		timeoutMS := int(timeout / time.Millisecond)
		resp, err := ExecInSandbox(ctx, append([]string{command}, args...), "", timeoutMS, nil)
		if err != nil {
			return nil, fmt.Errorf("command probe %q in sandbox: %w", command, err)
		}
		body := resp.Stdout
		if resp.Stderr != "" {
			if body != "" {
				body += "\n"
			}
			body += resp.Stderr
		}
		return &chainProtocolResult{
			Status:     0,
			Body:       body,
			DurationMS: resp.DurationMS,
		}, nil
	}

	registry := flowengine.NewRegistry()
	if err := registry.RegisterProgram(flowengine.ProgramSpec{Name: command, Path: command}); err != nil {
		return nil, fmt.Errorf("command probe %q: %w", command, err)
	}
	start := time.Now()
	stepCtx, cancel := timeoutContext(ctx, timeout)
	defer cancel()
	result, err := flowengine.NewProcessExecutor(registry).Execute(stepCtx, flowengine.Step{
		ID:      "chain-command",
		Kind:    "process",
		Program: command,
		Args:    args,
	}, nil)
	if err != nil {
		return nil, err
	}
	return &chainProtocolResult{
		Status:     0,
		Body:       flowResultBody(result),
		DurationMS: time.Since(start).Milliseconds(),
		ExtraVars:  result.Values,
	}, nil
}

func runArtifactProbe(ctx context.Context, p arsenal.Probe, target string, vars map[string]string, timeout time.Duration) (*chainProtocolResult, error) {
	generator := strings.TrimSpace(p.Generator)
	if generator == "" {
		generator = "text"
	}
	if generator != "text" {
		return nil, fmt.Errorf("artifact generator %q is not registered", generator)
	}
	name := flowProbeValue(target, vars, p.Path)
	if strings.TrimSpace(name) == "" {
		name = "artifact.txt"
	}
	content := flowProbeValue(target, vars, p.Body)

	registry := flowengine.NewRegistry()
	if err := registry.RegisterGenerator("text", textArtifactGenerator{}); err != nil {
		return nil, err
	}
	start := time.Now()
	stepCtx, cancel := timeoutContext(ctx, timeout)
	defer cancel()
	result, err := flowengine.NewArtifactExecutor(registry, "").Execute(stepCtx, flowengine.Step{
		ID:        "chain-artifact",
		Kind:      "artifact",
		Generator: "text",
		Input: map[string]any{
			"name":    name,
			"content": content,
		},
	}, vars)
	if err != nil {
		return nil, err
	}
	return &chainProtocolResult{
		Status:     0,
		Body:       strings.Join(result.Artifacts, "\n"),
		DurationMS: time.Since(start).Milliseconds(),
		ExtraVars:  result.Values,
	}, nil
}

func runBrowserProbe(ctx context.Context, p arsenal.Probe, target string, vars map[string]string, timeout time.Duration) (*chainProtocolResult, error) {
	command := strings.TrimSpace(os.Getenv(browserCLIEnv))
	if command == "" {
		command = "playwright-cli"
	}
	script := flowProbeValue(target, vars, p.Script)
	if SandboxRequired() {
		return runBrowserProbeSandbox(ctx, script, timeout)
	}
	runner := flowengine.CLIBrowserRunner{
		Command: command,
		Args:    []string{"run-code", "--filename={script}"},
	}
	start := time.Now()
	stepCtx, cancel := timeoutContext(ctx, timeout)
	defer cancel()
	result, err := flowengine.NewBrowserExecutor(runner).Execute(stepCtx, flowengine.Step{
		ID:     "chain-browser",
		Kind:   "browser",
		Script: script,
	}, vars)
	if err != nil {
		return nil, err
	}
	return &chainProtocolResult{
		Status:     0,
		Body:       flowResultBody(result),
		DurationMS: time.Since(start).Milliseconds(),
		ExtraVars:  result.Values,
	}, nil
}

// runBrowserProbeSandbox executes the same playwright-cli script in the task
// worker. The panel has playwright-cli in its image, but the worker does not
// necessarily have it; failing closed here is better than silently running the
// browser on the panel host while ARTEX_SANDBOX=required claims isolation.
func runBrowserProbeSandbox(ctx context.Context, script string, timeout time.Duration) (*chainProtocolResult, error) {
	timeoutMS := int(timeout / time.Millisecond)
	if timeoutMS <= 0 {
		timeoutMS = int(webToolDefaultTimeout / time.Millisecond)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(script))
	shell := fmt.Sprintf(
		"set -eu; d=$(mktemp -d); trap 'rm -rf \"$d\"' EXIT; printf '%%s' '%s' | base64 -d > \"$d/script.js\"; playwright-cli run-code --filename \"$d/script.js\"",
		encoded,
	)
	resp, err := ExecInSandbox(ctx, []string{"bash", "-lc", shell}, "", timeoutMS, nil)
	if err != nil {
		return nil, fmt.Errorf("browser probe in sandbox: %w", err)
	}
	body := resp.Stdout
	if resp.Stderr != "" {
		if body != "" {
			body += "\n"
		}
		body += resp.Stderr
	}
	if resp.ExitCode != 0 {
		if strings.TrimSpace(body) == "" {
			return nil, fmt.Errorf("browser probe in sandbox exited %d", resp.ExitCode)
		}
		return nil, fmt.Errorf("browser probe in sandbox exited %d: %s", resp.ExitCode, strings.TrimSpace(body))
	}
	return &chainProtocolResult{Status: 0, Body: body, DurationMS: resp.DurationMS}, nil
}

type textArtifactGenerator struct{}

func (textArtifactGenerator) Generate(_ context.Context, input map[string]any, _ map[string]string) ([]flowengine.Artifact, error) {
	name, _ := input["name"].(string)
	content, _ := input["content"].(string)
	if strings.TrimSpace(name) == "" {
		name = "artifact.txt"
	}
	return []flowengine.Artifact{{Name: name, Data: []byte(content)}}, nil
}

func flowProbeValue(target string, vars map[string]string, value string) string {
	return arsenal.ApplyVars(arsenal.Expand(value, target), vars)
}

func timeoutContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

func flowResultBody(result flowengine.Result) string {
	body := result.Stdout
	if result.Stderr != "" {
		if body != "" {
			body += "\n"
		}
		body += result.Stderr
	}
	if result.Truncated {
		body += "\n[output truncated]"
	}
	return body
}
