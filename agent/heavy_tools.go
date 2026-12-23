package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

type heavyToolInput struct {
	URL       string            `json:"url"`
	Method    string            `json:"method"`
	Data      string            `json:"data"`
	Param     string            `json:"param"`
	Headers   map[string]string `json:"headers"`
	Cookies   map[string]string `json:"cookies"`
	Command   string            `json:"command"`
	Chain     string            `json:"chain"`
	Encoding  string            `json:"encoding"`
	OOB       bool              `json:"oob"`
	TimeoutMS int               `json:"timeout_ms"`
}

func (t *ToolSet) commixScan() actool.CoreTool {
	return writeTool("commix_scan",
		"Run the worker's pinned commix against one command-injection candidate and return a bounded transcript. Use it after param_probe or a manual request shows a suspicious parameter; commix's own output is evidence to review, not an automatic finding. It uses the task worker's network and proxy.",
		obj(map[string]any{
			"url":        str("target URL, including the injectable parameter if known"),
			"method":     str("HTTP method; default GET"),
			"data":       str("request body for POST"),
			"param":      str("optional parameter name to focus on"),
			"headers":    map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"cookies":    map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"oob":        map[string]any{"type": "boolean", "description": "enable commix out-of-band mode"},
			"timeout_ms": intp("command timeout; default 120000, max 600000"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a heavyToolInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			argv := []string{"python3", "/opt/commix/commix.py", "--batch", "--url=" + a.URL}
			if strings.TrimSpace(a.Method) != "" {
				argv = append(argv, "--method="+strings.ToUpper(strings.TrimSpace(a.Method)))
			}
			if a.Data != "" {
				argv = append(argv, "--data="+a.Data)
			}
			if a.Param != "" {
				argv = append(argv, "--param="+a.Param)
			}
			if a.OOB {
				argv = append(argv, "--oob")
			}
			for k, v := range a.Headers {
				argv = append(argv, "--header="+k+": "+v)
			}
			for k, v := range a.Cookies {
				argv = append(argv, "--cookie="+k+"="+v)
			}
			return t.runHeavy(ctx, "commix_scan", argv, a.TimeoutMS, func(stdout string) toolEnvelope {
				low := strings.ToLower(stdout)
				if strings.Contains(low, "vulnerable") || strings.Contains(low, "command injection") {
					return toolEnvelope{
						OK: true, Summary: "commix reported a command-injection lead",
						Findings: []toolFinding{toolFindingOrEmpty("Command injection candidate", "high", "commix reported a vulnerable parameter; replay the proof command before reporting.")},
						Raw:      stdout,
					}
				}
				return toolEnvelope{OK: true, Summary: "commix finished without a confirmed injection", Raw: stdout}
			})
		})
}

func (t *ToolSet) sstiScan() actool.CoreTool {
	return writeTool("ssti_scan",
		"Run the worker's pinned SSTImap against one template-injection candidate. The default command is id; a uid= response is a strong lead. It uses the task worker's network and proxy.",
		obj(map[string]any{
			"url":        str("target URL, including the candidate parameter"),
			"data":       str("optional POST body"),
			"param":      str("optional parameter name"),
			"command":    str("OS command to run; default id"),
			"timeout_ms": intp("command timeout; default 120000, max 600000"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a heavyToolInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			cmd := strings.TrimSpace(a.Command)
			if cmd == "" {
				cmd = "id"
			}
			argv := []string{"python3", "/opt/sstimap/sstimap.py", "-u", a.URL, "--os-cmd", cmd, "--batch"}
			if a.Data != "" {
				argv = append(argv, "--data", a.Data)
			}
			if a.Param != "" {
				argv = append(argv, "--param", a.Param)
			}
			return t.runHeavy(ctx, "ssti_scan", argv, a.TimeoutMS, func(stdout string) toolEnvelope {
				// "id" must show a real uid; a bare substring match would accept
				// words such as "invalid" or "consider". Other commands are matched
				// only when they are not the default id probe.
				if strings.Contains(stdout, "uid=") || (cmd != "id" && strings.Contains(stdout, cmd)) {
					return toolEnvelope{
						OK: true, Summary: "SSTImap returned command output",
						Findings: []toolFinding{toolFindingOrEmpty("Server-side template injection", "critical", "SSTImap executed the requested command; capture the exact request and output as evidence.")},
						Raw:      stdout,
					}
				}
				return toolEnvelope{OK: true, Summary: "SSTImap finished without command output", Raw: stdout}
			})
		})
}

func (t *ToolSet) javaPayload() actool.CoreTool {
	return writeTool("java_payload",
		"Generate a Java deserialization payload with the worker's pinned ysoserial. It returns a base64 payload and never sends it; use http_request or a chain step to deliver it and then prove execution.",
		obj(map[string]any{
			"chain":      str("ysoserial gadget chain, for example CommonsCollections6"),
			"command":    str("command to encode in the payload"),
			"encoding":   map[string]any{"type": "string", "enum": []any{"base64", "raw"}, "description": "output encoding; default base64"},
			"timeout_ms": intp("command timeout; default 60000, max 300000"),
		}, "chain", "command"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a heavyToolInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			argv := []string{"java", "-jar", "/opt/ysoserial/ysoserial.jar", a.Chain, a.Command}
			return t.runHeavy(ctx, "java_payload", argv, a.TimeoutMS, func(stdout string) toolEnvelope {
				enc := strings.ToLower(strings.TrimSpace(a.Encoding))
				if enc == "" || enc == "base64" {
					stdout = base64.StdEncoding.EncodeToString([]byte(stdout))
				}
				return toolEnvelope{OK: true, Summary: "ysoserial payload generated", Vars: map[string]string{"JAVA_PAYLOAD": stdout}, Data: map[string]any{"payload": stdout, "chain": a.Chain, "encoding": heavyFirstNonEmpty(enc, "base64")}, Raw: "Payload generation only; delivery and execution proof are separate steps."}
			})
		})
}

func (t *ToolSet) phpPayload() actool.CoreTool {
	return writeTool("php_payload",
		"Generate a PHP deserialization/PHAR payload with the worker's pinned phpggc. It returns the payload and never sends it; use http_request or a chain step to deliver it and prove impact.",
		obj(map[string]any{
			"chain":      str("phpggc gadget chain, for example Laravel/RCE1"),
			"command":    str("command or PHP code for the chain"),
			"encoding":   map[string]any{"type": "string", "enum": []any{"raw", "base64", "url"}, "description": "output encoding; default raw"},
			"timeout_ms": intp("command timeout; default 60000, max 300000"),
		}, "chain", "command"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a heavyToolInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			argv := []string{"php", "/opt/phpggc/phpggc", a.Chain, a.Command}
			return t.runHeavy(ctx, "php_payload", argv, a.TimeoutMS, func(stdout string) toolEnvelope {
				enc := strings.ToLower(strings.TrimSpace(a.Encoding))
				switch enc {
				case "base64":
					stdout = base64.StdEncoding.EncodeToString([]byte(stdout))
				case "url":
					stdout = strings.ReplaceAll(strings.ReplaceAll(stdout, "%", "%25"), " ", "%20")
				}
				return toolEnvelope{OK: true, Summary: "phpggc payload generated", Vars: map[string]string{"PHP_PAYLOAD": stdout}, Data: map[string]any{"payload": stdout, "chain": a.Chain, "encoding": heavyFirstNonEmpty(enc, "raw")}, Raw: "Payload generation only; delivery and execution proof are separate steps."}
			})
		})
}

func (t *ToolSet) runHeavy(ctx context.Context, name string, argv []string, timeoutMS int, build func(stdout string) toolEnvelope) (actool.Result, error) {
	if timeoutMS <= 0 {
		timeoutMS = 120000
	}
	if timeoutMS > 600000 {
		timeoutMS = 600000
	}
	resp, err := ExecInSandbox(ctx, argv, "", timeoutMS, nil)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("%s: %v", name, err)), nil
	}
	stdout := resp.Stdout
	if strings.TrimSpace(stdout) == "" && resp.Stderr != "" {
		stdout = resp.Stderr
	}
	env := build(stdout)
	if resp.ExitCode != 0 {
		env.OK = false
		env.Summary = fmt.Sprintf("%s exited %d", name, resp.ExitCode)
		if env.Raw == "" {
			env.Raw = strings.TrimSpace(resp.Stderr)
		}
	}
	return toolResult(env)
}

func heavyFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
