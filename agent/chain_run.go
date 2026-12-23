package agent

// chain_run is chain_plan's other half: it sends the steps that have a probe,
// judges each one against the expectation written next to it, and stops at the
// first step that fails or needs a human. The plan stays a hypothesis: nothing
// here retries blindly, and a step with a placeholder it cannot fill is never
// sent with braces in it.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/arsenal"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) chainRun() actool.CoreTool {
	return writeTool("chain_run",
		"Run one getshell chain step by step: each step that carries a machine-readable probe is executed, judged against its own expectation, and the run stops at the first failure or at the first step that needs a human judgement. HTTP and SSRF probes go through the same recording proxy and target gate as http_request; redis probes speak RESP over a gated TCP connection; mysql probes use the real driver through the same gate. "+
			"Steps without a probe come back in next with their instruction and request: do that one yourself, then call chain_run again with from_step set past it. "+
			"Placeholders are filled from target and vars; a probe still holding a placeholder is reported in missing and is never sent. "+
			"Every value this call is given or learns is remembered per (task, chain, target): redis CONFIG GET yields REDIS_DIR/REDIS_DB_FILE, mysql result columns yield MYSQL_VERSION/SECURE_FILE_PRIV/MYSQL_DATADIR/MYSQL_PLUGIN_DIR, and your own vars are kept. A later call (a resume, another round) continues without retyping them; vars passed now override the remembered ones and vars_from says which is which. "+
			"A step whose probe needs USER/PASSWORD that were not supplied borrows the task's matching test account (see list_task_credentials) for that one step; passwords are never remembered. "+
			"Use dry_run to see which steps are runnable before sending anything. Every call that actually sent a probe is recorded in the task's arsenal ledger automatically. "+
			"Returns: {status, ran:[{step,do,protocol,method,url,status,ok,checks,preview,extracted}], stopped_at, reason, next, missing, vars, vars_from, credential_used, remembered, verify, record, recorded, trace}. Status: completed | failed | manual | blocked | partial | dry_run. trace.id can be passed to chain_replay for a safe, executor-free replay of the recorded steps.",
		obj(map[string]any{
			"chain_id":         str("the chain id from arsenal_search, e.g. actuator-to-shell"),
			"target":           str("base URL or host to run against, e.g. http://10.0.0.9:8080"),
			"vars":             map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "placeholder values, e.g. {USER:admin, PASSWORD:admin, UPLOAD_ENDPOINT:/upload}"},
			"from_step":        intp("1-based step to resume at; default 1"),
			"max_steps":        intp("maximum probes to send in this call; default 6, max 12"),
			"dry_run":          map[string]any{"type": "boolean", "description": "list each step's runnability and missing placeholders without sending anything"},
			"timeout_ms":       intp("per-request timeout in milliseconds; default 15000, max 60000"),
			"max_body_bytes":   intp("maximum response body bytes per step; default 1048576, max 5242880"),
			"follow_redirects": map[string]any{"type": "boolean", "description": "follow 3xx through the target gate (default false)"},
		}, "chain_id", "target"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ChainID         string            `json:"chain_id"`
				Target          string            `json:"target"`
				Vars            map[string]string `json:"vars"`
				FromStep        int               `json:"from_step"`
				MaxSteps        int               `json:"max_steps"`
				DryRun          bool              `json:"dry_run"`
				TimeoutMS       int               `json:"timeout_ms"`
				MaxBodyBytes    int64             `json:"max_body_bytes"`
				FollowRedirects bool              `json:"follow_redirects"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.ChainID) == "" {
				return actool.Errorf("chain_id is required"), nil
			}
			if strings.TrimSpace(a.Target) == "" {
				return actool.Errorf("target is required: chain_run has to know where to send the probes"), nil
			}
			ix, err := arsenal.Load()
			if err != nil {
				return actool.Errorf("chain_run failed: " + err.Error()), nil
			}
			c, ok := ix.Chain(a.ChainID)
			if !ok {
				ids := make([]string, 0, len(ix.Chains()))
				for _, ch := range ix.Chains() {
					ids = append(ids, ch.ID)
				}
				return actool.Errorf(fmt.Sprintf("no chain %q; available: %s", a.ChainID, strings.Join(ids, ", "))), nil
			}
			plan := c.Plan(a.Target)
			// A chain spans calls: the remembered run is the baseline, this call's vars
			// override it, and a probe's own extraction overrides both as it lands.
			saved, _, savedErr := t.loadChainVars(ctx, plan.ID, a.Target)
			vars, varsFrom := mergeChainVars(
				chainVarLayer{from: chainVarFromSaved, vars: saved},
				chainVarLayer{from: chainVarFromArg, vars: normalizeChainVars(a.Vars)},
			)
			applyChainDefaults(vars, varsFrom)
			credVars, credLabel := t.chainCredentials(ctx, a.Target)
			if a.FromStep < 1 {
				a.FromStep = 1
			}
			if a.FromStep > len(plan.Steps) {
				return actool.Errorf(fmt.Sprintf("from_step %d is past the last step (%d)", a.FromStep, len(plan.Steps))), nil
			}
			if a.MaxSteps <= 0 {
				a.MaxSteps = 6
			}
			if a.MaxSteps > 12 {
				a.MaxSteps = 12
			}
			timeout := time.Duration(a.TimeoutMS) * time.Millisecond
			if timeout <= 0 {
				timeout = webToolDefaultTimeout
			}
			if timeout > webToolMaxTimeout {
				timeout = webToolMaxTimeout
			}
			maxBody := a.MaxBodyBytes
			if maxBody <= 0 {
				maxBody = webToolDefaultMaxBody
			}
			if maxBody > webToolMaxBody {
				maxBody = webToolMaxBody
			}

			out := map[string]any{
				"chain":  plan.ID,
				"name":   plan.Name,
				"target": a.Target,
				"entry":  plan.Entry,
				"verify": plan.Verify,
				"record": plan.Record,
				"vars":   vars,
			}
			if savedErr != nil {
				out["vars_error"] = savedErr.Error()
			}

			if a.DryRun {
				steps := make([]map[string]any, 0, len(plan.Steps))
				for i, s := range plan.Steps {
					brief := chainStepBrief(i, s)
					if s.Probe == nil {
						brief["runnable"] = false
						brief["why"] = "no machine-readable probe: this step is a judgement call"
					} else {
						stepVars, usedCred := chainStepVars(*s.Probe, a.Target, vars, credVars, credLabel)
						if usedCred != "" {
							brief["credential"] = usedCred
						}
						if missing := s.Probe.ProbeMissing(a.Target, stepVars); len(missing) > 0 {
							brief["runnable"] = false
							brief["missing"] = missing
						} else {
							brief["runnable"] = true
							brief["method"] = s.Probe.MethodName()
							switch s.Probe.ProtocolName() {
							case "http", "ssrf":
								if u, err := chainProbeURL(*s.Probe, a.Target, stepVars); err == nil {
									brief["url"] = u
								}
							case "tool":
								brief["tool"] = s.Probe.Tool
							default:
								if addr, err := s.Probe.TCPAddress(a.Target); err == nil {
									brief["address"] = addr
								}
							}
						}
					}
					steps = append(steps, brief)
				}
				out["status"] = "dry_run"
				out["steps"] = steps
				out["vars_from"] = varsFrom
				return jsonResult(out)
			}

			ran := make([]map[string]any, 0, a.MaxSteps)
			status := "completed"
			stoppedAt := 0
			reason := ""
			var next map[string]any
			var missing []string

			for i := a.FromStep - 1; i < len(plan.Steps); i++ {
				if len(ran) >= a.MaxSteps {
					status = "partial"
					stoppedAt = i + 1
					reason = fmt.Sprintf("max_steps %d reached with %d step(s) left", a.MaxSteps, len(plan.Steps)-i)
					next = chainStepBrief(i, plan.Steps[i])
					break
				}
				s := plan.Steps[i]
				if s.Probe == nil {
					status = "manual"
					stoppedAt = i + 1
					reason = "step " + fmt.Sprint(i+1) + " has no machine-readable probe"
					next = chainStepBrief(i, s)
					break
				}
				stepVars, usedCred := chainStepVars(*s.Probe, a.Target, vars, credVars, credLabel)
				if m := s.Probe.ProbeMissing(a.Target, stepVars); len(m) > 0 {
					status = "blocked"
					stoppedAt = i + 1
					missing = m
					reason = "step " + fmt.Sprint(i+1) + " still needs " + strings.Join(m, ", ")
					next = chainStepBrief(i, s)
					break
				}
				stepOut, verdict, extracted, perr := t.runChainProbe(ctx, *s.Probe, a.Target, stepVars, timeout, maxBody, a.FollowRedirects)
				if perr != nil {
					status = "failed"
					stoppedAt = i + 1
					reason = "step " + fmt.Sprint(i+1) + ": " + perr.Error()
					ran = append(ran, map[string]any{"step": i + 1, "do": s.Do, "protocol": s.Probe.ProtocolName(), "ok": false, "error": perr.Error()})
					break
				}
				stepOut["step"] = i + 1
				stepOut["do"] = s.Do
				if usedCred != "" {
					stepOut["credential"] = usedCred
				}
				if verdict.OK && len(extracted) > 0 {
					for k, v := range extracted {
						vars[k] = v
						varsFrom[k] = chainVarFromProbe
					}
					stepOut["extracted"] = extracted
				}
				ran = append(ran, stepOut)
				if !verdict.OK {
					status = "failed"
					stoppedAt = i + 1
					reason = "step " + fmt.Sprint(i+1) + " did not meet its expectation"
					next = chainStepBrief(i, s)
					break
				}
			}
			if status == "completed" && len(ran) == 0 {
				status = "manual"
				stoppedAt = a.FromStep
				reason = "step " + fmt.Sprint(a.FromStep) + " has no machine-readable probe"
				next = chainStepBrief(a.FromStep-1, plan.Steps[a.FromStep-1])
			}
			out["status"] = status
			out["ran"] = ran
			out["vars"] = vars
			out["vars_from"] = varsFrom
			if credLabel != "" {
				out["credential_used"] = credLabel
			}
			if stoppedAt > 0 {
				out["stopped_at"] = stoppedAt
			}
			if reason != "" {
				out["reason"] = reason
			}
			if next != nil {
				out["next"] = next
			}
			if len(missing) > 0 {
				out["missing"] = missing
			}
			if status == "completed" {
				out["note"] = "Every runnable step passed. The chain's own verify list still has to hold before the foothold is real; record it with " + plan.Record + "."
			}
			if tr := t.recordChainTrace(plan, a.Target, a.FromStep, status, reason, ran, vars); tr != nil {
				out["trace"] = tr
			}
			if rec := t.recordChainRun(plan, a.Target, status, ran, reason); rec != nil {
				out["recorded"] = rec
			}
			if rec := t.rememberChainVars(ctx, plan.ID, a.Target, vars); rec != nil {
				out["remembered"] = rec
			}
			return jsonResult(out)
		})
}

// runChainProbe dispatches one probe to its protocol executor and returns the
// transcript-shaped step output plus any variables the next step can use.
func (t *ToolSet) runChainProbe(ctx context.Context, p arsenal.Probe, target string, vars map[string]string, timeout time.Duration, maxBody int64, follow bool) (map[string]any, arsenal.Verdict, map[string]string, error) {
	if p.ProtocolName() != "http" {
		pres, err := t.chainProtocolProbe(ctx, p, target, vars, timeout, maxBody, follow)
		if err != nil {
			return nil, arsenal.Verdict{}, nil, err
		}
		verdict := p.Judge(pres.Status, pres.Body)
		out := map[string]any{
			"protocol":    p.ProtocolName(),
			"status":      pres.Status,
			"ok":          verdict.OK,
			"checks":      verdict.Checks,
			"body_bytes":  len(pres.Body),
			"duration_ms": pres.DurationMS,
			"preview":     chainPreview(pres.Body),
		}
		extracted := p.ExtractVars(pres.Body)
		if verdict.OK {
			for k, v := range pres.ExtraVars {
				if extracted == nil {
					extracted = map[string]string{}
				}
				extracted[k] = v
			}
		}
		return out, verdict, extracted, nil
	}
	spec, err := chainProbeSpec(p, target, vars, timeout, maxBody, follow)
	if err != nil {
		return nil, arsenal.Verdict{}, nil, err
	}
	resp, err := t.executeWebRequest(ctx, "chain_run", spec)
	if err != nil {
		return nil, arsenal.Verdict{}, nil, err
	}
	verdict := p.Judge(resp.Status, resp.Body)
	out := map[string]any{
		"method":      spec.Method,
		"url":         spec.URL,
		"status":      resp.Status,
		"ok":          verdict.OK,
		"checks":      verdict.Checks,
		"body_bytes":  resp.BodyBytes,
		"duration_ms": resp.DurationMS,
		"preview":     chainPreview(resp.Body),
	}
	return out, verdict, p.ExtractVars(resp.Body), nil
}

// chainArsenalID maps a chain to the shelf entry it exercises. The shelf is a
// payload library; a chain is a route through it. Keeping the map here means a
// new chain has to name its payload explicitly instead of silently vanishing
// from the hit-rate history.
func chainArsenalID(chainID string) string {
	switch chainID {
	case "upload-to-shell":
		return "upload-bypass"
	case "actuator-to-shell":
		return "spring-actuator-read"
	case "nacos-to-shell":
		return "nacos-default"
	case "redis-to-shell":
		return "redis-unauth"
	case "mysql-to-shell":
		return "mysql-outfile"
	case "jenkins-to-shell":
		return "jenkins-console"
	case "tomcat-to-shell":
		return "tomcat-manager"
	case "ssrf-to-internal":
		return "ssrf"
	case "jwt-to-admin":
		return "jwt-weak"
	}
	return ""
}

// recordChainRun writes the chain's outcome into the task's arsenal ledger, so
// the next arsenal_search sorts by what actually worked here. Only calls that
// sent at least one probe are recorded; a dry-run or a blocked first step is not
// evidence that the payload failed.
func (t *ToolSet) recordChainRun(c arsenal.Chain, target, status string, ran []map[string]any, reason string) map[string]any {
	if t == nil || t.ts == nil || t.taskID <= 0 || len(ran) == 0 {
		return nil
	}
	arsenalID := chainArsenalID(c.ID)
	if arsenalID == "" {
		return nil
	}
	result := "unknown"
	switch status {
	case "completed":
		result = "worked"
	case "failed":
		result = "failed"
	}
	evidence := fmt.Sprintf("chain_run %s: status=%s, ran=%d/%d", c.ID, status, len(ran), len(c.Steps))
	if reason != "" {
		evidence += "; stopped: " + reason
	}
	if len(evidence) > 2000 {
		evidence = evidence[:2000]
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hit, err := t.ts.Arsenal(t.taskID).Record(ctx, db.TaskArsenalHitInput{
		ArsenalID: arsenalID,
		Name:      c.Name,
		Stack:     strings.Join(c.When, ", "),
		Target:    target,
		Result:    result,
		Evidence:  evidence,
		Notes:     "auto-recorded by chain_run",
	})
	if err != nil {
		return map[string]any{"arsenal_id": arsenalID, "result": result, "error": err.Error()}
	}
	return map[string]any{"arsenal_id": arsenalID, "result": result, "hit_id": hit.ID}
}

func normalizeChainVars(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		k = strings.TrimSpace(k)
		k = strings.TrimPrefix(k, "{{")
		k = strings.TrimSuffix(k, "}}")
		if k != "" {
			out[k] = v
		}
	}
	return out
}

func chainStepBrief(i int, s arsenal.Step) map[string]any {
	out := map[string]any{
		"step":    i + 1,
		"do":      s.Do,
		"request": s.Request,
		"expect":  s.Expect,
	}
	if s.Probe != nil {
		out["probe"] = true
	}
	return out
}

func chainProbeURL(p arsenal.Probe, target string, vars map[string]string) (string, error) {
	p.Path = arsenal.ApplyVars(arsenal.Expand(p.Path, target), vars)
	return p.RequestURL(target)
}

func chainProbeSpec(p arsenal.Probe, target string, vars map[string]string, timeout time.Duration, maxBody int64, follow bool) (webRequestSpec, error) {
	path := arsenal.ApplyVars(arsenal.Expand(p.Path, target), vars)
	pp := p
	pp.Path = path
	u, err := pp.RequestURL(target)
	if err != nil {
		return webRequestSpec{}, err
	}
	headers := map[string]string{}
	for k, v := range p.Headers {
		headers[k] = arsenal.ApplyVars(arsenal.Expand(v, target), vars)
	}
	body := arsenal.ApplyVars(arsenal.Expand(p.Body, target), vars)
	if len(p.Form) > 0 {
		form := url.Values{}
		for k, v := range p.Form {
			form.Set(k, arsenal.ApplyVars(arsenal.Expand(v, target), vars))
		}
		body = form.Encode()
		if _, ok := headers["Content-Type"]; !ok {
			headers["Content-Type"] = "application/x-www-form-urlencoded"
		}
	}
	if p.Multipart != nil {
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		ct := arsenal.ApplyVars(arsenal.Expand(p.Multipart.ContentType, target), vars)
		h := textproto.MIMEHeader{}
		if ct != "" {
			h["Content-Type"] = []string{ct}
		}
		filename := arsenal.ApplyVars(arsenal.Expand(p.Multipart.Filename, target), vars)
		field := arsenal.ApplyVars(p.Multipart.Field, vars)
		h["Content-Disposition"] = []string{fmt.Sprintf("form-data; name=%q; filename=%q", field, filename)}
		part, err := w.CreatePart(h)
		if err != nil {
			return webRequestSpec{}, err
		}
		if _, err := part.Write([]byte(arsenal.ApplyVars(arsenal.Expand(p.Multipart.Content, target), vars))); err != nil {
			return webRequestSpec{}, err
		}
		_ = w.Close()
		body = buf.String()
		if _, ok := headers["Content-Type"]; !ok {
			headers["Content-Type"] = w.FormDataContentType()
		}
	}
	if p.BasicAuth != nil {
		user := arsenal.ApplyVars(arsenal.Expand(p.BasicAuth.User, target), vars)
		pass := arsenal.ApplyVars(arsenal.Expand(p.BasicAuth.Password, target), vars)
		headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	}
	return webRequestSpec{
		URL:             u,
		Method:          p.MethodName(),
		Headers:         headers,
		Body:            body,
		FollowRedirects: follow,
		Timeout:         timeout,
		MaxBody:         maxBody,
	}, nil
}

// chainPreview keeps a response readable without carrying a whole body into the
// transcript: control characters other than newlines are dropped, then the
// first 700 runes survive.
func chainPreview(body string) string {
	body = strings.Map(func(r rune) rune {
		switch r {
		case 9, 10, 13:
			return r
		}
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, body)
	rs := []rune(body)
	if len(rs) > 700 {
		return string(rs[:700]) + "…"
	}
	return string(rs)
}
