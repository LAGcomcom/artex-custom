package agent

import (
	"context"
	"net"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/arsenal"
	"github.com/Autumn-27/artex/db"
)

// Where a chain variable came from, as reported in chain_run's vars_from.
const (
	chainVarFromArg     = "arg"
	chainVarFromSaved   = "saved"
	chainVarFromProbe   = "probe"
	chainVarFromDefault = "default"
)

type chainVarLayer struct {
	from string
	vars map[string]string
}

// mergeChainVars applies layers in increasing precedence. Later layers win, so
// the call's own vars override what an earlier call remembered, and a probe's
// extraction (applied key by key in the run loop) overrides both. Only present,
// non-empty values participate: a partial vars argument never wipes the rest.
func mergeChainVars(layers ...chainVarLayer) (map[string]string, map[string]string) {
	values := map[string]string{}
	from := map[string]string{}
	for _, l := range layers {
		for name, value := range l.vars {
			name = db.NormalizeChainVarName(name)
			if name == "" || strings.TrimSpace(value) == "" {
				continue
			}
			values[name] = value
			from[name] = l.from
		}
	}
	return values, from
}

func withChainVars(base, extra map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		if strings.TrimSpace(v) != "" {
			out[k] = v
		}
	}
	return out
}

// applyChainDefaults fills the values that are ours to choose once the step's
// real decision (where the document root is) has been made: a shell name and the
// URL that serves it. Provenance stays "default", so a default is never mistaken
// for something a probe proved.
func applyChainDefaults(vars, from map[string]string) {
	if strings.TrimSpace(vars["DOCROOT"]) == "" {
		return
	}
	if strings.TrimSpace(vars["WEBSHELL_NAME"]) == "" {
		vars["WEBSHELL_NAME"] = "x.php"
		from["WEBSHELL_NAME"] = chainVarFromDefault
	}
	if strings.TrimSpace(vars["WEB_PATH"]) == "" {
		name := strings.TrimLeft(strings.TrimSpace(vars["WEBSHELL_NAME"]), "/")
		if name != "" {
			vars["WEB_PATH"] = "/" + name
			from["WEB_PATH"] = chainVarFromDefault
		}
	}
}

// chainTargetHost reduces a target to the host a credential domain is compared
// against: http://10.0.0.9:8080/x -> 10.0.0.9, 10.0.0.9:3306 -> 10.0.0.9.
func chainTargetHost(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil {
			return strings.ToLower(u.Hostname())
		}
		return ""
	}
	if host, _, err := net.SplitHostPort(target); err == nil {
		return strings.ToLower(host)
	}
	return strings.ToLower(target)
}

// chainCredentialFor picks the account that belongs to the target host: an exact
// domain match beats a parent domain, and the most recently recorded match wins
// a tie (the list is id ascending). An entry without a password is a note asking
// for an account, not a usable login, so it is skipped.
func chainCredentialFor(creds []db.TaskCredential, target string) (db.TaskCredential, bool) {
	host := chainTargetHost(target)
	if host == "" {
		return db.TaskCredential{}, false
	}
	bestScore := 0
	var best db.TaskCredential
	for _, c := range creds {
		domain := strings.ToLower(strings.TrimSpace(c.Domain))
		if domain == "" || strings.TrimSpace(c.Username) == "" || strings.TrimSpace(c.Password) == "" {
			continue
		}
		score := 0
		switch {
		case domain == host:
			score = 2
		case strings.HasSuffix(host, "."+domain):
			score = 1
		}
		if score == 0 {
			continue
		}
		if score >= bestScore {
			best, bestScore = c, score
		}
	}
	return best, bestScore > 0
}

// chainCredentialVars turns the chosen account into the two placeholders every
// login step in the shelf uses, plus a label that says where it came from.
func chainCredentialVars(creds []db.TaskCredential, target string) (map[string]string, string) {
	c, ok := chainCredentialFor(creds, target)
	if !ok {
		return nil, ""
	}
	return map[string]string{"USER": c.Username, "PASSWORD": c.Password}, "task_credentials:" + c.Domain
}

// chainStepVars is the var set one step runs with: the run's vars, plus the
// task's test account when this probe has a USER/PASSWORD slot the run left
// empty. Credentials are applied per step and never remembered, so a password
// cannot drift into task_chain_vars.
func chainStepVars(p arsenal.Probe, target string, vars, credVars map[string]string, credLabel string) (map[string]string, string) {
	if len(credVars) == 0 {
		return vars, ""
	}
	needsLogin := false
	for _, name := range p.ProbeMissing(target, vars) {
		if name == "USER" || name == "PASSWORD" {
			needsLogin = true
			break
		}
	}
	if !needsLogin {
		return vars, ""
	}
	return withChainVars(vars, credVars), credLabel
}

// chainVarIsSecret keeps credentials out of task_chain_vars: the password is
// already sealed in task_credentials, and a plaintext copy would defeat that.
func chainVarIsSecret(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "password", "pass", "passwd", "token", "secret", "cookie", "authorization",
		"api_key", "apikey", "session", "session_id", "jwt":
		return true
	}
	return strings.Contains(n, "password") || strings.Contains(n, "secret") ||
		strings.HasSuffix(n, "_token") || strings.HasSuffix(n, "_key") ||
		strings.HasSuffix(n, "_cookie")
}

// chainTaskID resolves the task this run belongs to, caching it like the other
// task-scoped tools do.
func (t *ToolSet) chainTaskID() int64 {
	if t == nil {
		return 0
	}
	if t.taskID > 0 {
		return t.taskID
	}
	if t.ts != nil {
		if id, err := t.ts.TaskID(); err == nil && id > 0 {
			t.taskID = id
			return id
		}
	}
	return 0
}

// loadChainVars reads what earlier chain_run calls remembered for this chain and
// target. A missing store (tests, cross-task reads) simply means nothing is
// remembered yet.
func (t *ToolSet) loadChainVars(ctx context.Context, chainID, target string) (map[string]string, map[string]string, error) {
	if t == nil || t.ts == nil {
		return nil, nil, nil
	}
	taskID := t.chainTaskID()
	if taskID <= 0 {
		return nil, nil, nil
	}
	return t.ts.ChainVars(ctx, taskID, chainID, target)
}

// rememberChainVars writes the run's vars back, minus anything that looks like a
// credential. It never fails the run: losing a remembered value costs one extra
// round, failing the call would cost the evidence already gathered.
func (t *ToolSet) rememberChainVars(ctx context.Context, chainID, target string, vars map[string]string) map[string]any {
	if t == nil || t.ts == nil {
		return nil
	}
	taskID := t.chainTaskID()
	if taskID <= 0 || len(vars) == 0 {
		return nil
	}
	keep := make(map[string]string, len(vars))
	var skipped []string
	for name, value := range vars {
		if chainVarIsSecret(name) {
			skipped = append(skipped, name)
			continue
		}
		keep[name] = value
	}
	sortStrings(skipped)
	if len(keep) == 0 {
		return map[string]any{"count": 0, "skipped_secrets": skipped}
	}
	if err := t.ts.SaveChainVars(ctx, taskID, chainID, target, keep); err != nil {
		return map[string]any{"error": err.Error(), "skipped_secrets": skipped}
	}
	out := map[string]any{"count": len(keep)}
	if len(skipped) > 0 {
		out["skipped_secrets"] = skipped
	}
	return out
}

// chainCredentials loads the task's accounts once per call for the steps that
// need a login.
func (t *ToolSet) chainCredentials(ctx context.Context, target string) (map[string]string, string) {
	if t == nil || t.ts == nil {
		return nil, ""
	}
	taskID := t.chainTaskID()
	if taskID <= 0 {
		return nil, ""
	}
	creds, err := t.ts.TaskCredentialsFor(ctx, taskID)
	if err != nil || len(creds) == 0 {
		return nil, ""
	}
	return chainCredentialVars(creds, target)
}

func sortStrings(in []string) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && in[j] < in[j-1]; j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}
