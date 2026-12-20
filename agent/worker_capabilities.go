package agent

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// WorkerSkillRoot is the path where a sandbox worker sees the skill tree. The
// panel and the worker do not necessarily share a filesystem, so every path in
// injected skill instructions must use this root, not the panel-side skill dir.
const DefaultWorkerSkillRoot = "/app/skills"

// WorkerSkillRoot returns the configured worker-visible skill root.
func WorkerSkillRoot() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_WORKER_SKILL_ROOT")); v != "" {
		return v
	}
	return DefaultWorkerSkillRoot
}

// SkillWorkerDir maps a panel-side skill directory to the path the worker can
// read. Outside sandbox mode the panel and worker are the same host, so the real
// directory stays correct (and local development keeps working).
func SkillWorkerDir(panelDir string) string {
	if !SandboxRequired() {
		return panelDir
	}
	return path.Join(WorkerSkillRoot(), filepath.Base(panelDir))
}

// CapabilityView is the agent-facing capability set: the probed image facts plus
// the native tools an assembled agent actually has. Known=false is a first-class
// state: every skill that declares a requirement is filtered rather than
// optimistically allowed.
type CapabilityView struct {
	ImageID     string
	ImageDigest string
	Known       bool
	Commands    map[string]bool
	Paths       map[string]bool
	Env         map[string]bool
	NativeTools map[string]bool
	MCPs        map[string]bool
	Details     map[string]string
	ProbedAt    time.Time
	Source      string
	Reason      string
}

// CapabilityViewFromSandbox converts the wire model.
func CapabilityViewFromSandbox(c sandbox.WorkerCapabilities) CapabilityView {
	return CapabilityView{
		ImageID:     c.ImageID,
		ImageDigest: c.ImageDigest,
		Known:       c.Known,
		Commands:    cloneBoolMap(c.Commands),
		Paths:       cloneBoolMap(c.Paths),
		Env:         cloneBoolMap(c.Env),
		NativeTools: cloneBoolMap(c.NativeTools),
		MCPs:        cloneBoolMap(c.MCPs),
		Details:     cloneStringMap(c.Details),
		ProbedAt:    c.ProbedAt,
		Source:      "probe",
		Reason:      c.Error,
	}
}

func cloneBoolMap(in map[string]bool) map[string]bool {
	out := map[string]bool{}
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		out[k] = v
	}
	return out
}

// ParseCapabilityProbe parses the sandbox probe protocol into the agent view.
func ParseCapabilityProbe(stdout, stderr string) CapabilityView {
	return CapabilityViewFromSandbox(sandbox.ParseCapabilityProbe(stdout, stderr))
}

// UnknownCapabilityView is the conservative fallback.
func UnknownCapabilityView(reason string) CapabilityView {
	return CapabilityView{
		Known:    false,
		Commands: map[string]bool{},
		Paths:    map[string]bool{},
		Env:      map[string]bool{},
		Details:  map[string]string{},
		Source:   "unknown",
		Reason:   reason,
	}
}

type capabilityContextKey struct{}

// WithWorkerCapabilities puts a resolved capability set on one run context.
func WithWorkerCapabilities(ctx context.Context, caps CapabilityView) context.Context {
	return context.WithValue(ctx, capabilityContextKey{}, caps)
}

// WorkerCapabilitiesFromContext returns the per-run capability set.
func WorkerCapabilitiesFromContext(ctx context.Context) (CapabilityView, bool) {
	if ctx == nil {
		return CapabilityView{}, false
	}
	v, ok := ctx.Value(capabilityContextKey{}).(CapabilityView)
	return v, ok
}

var workerCapabilityProvider atomic.Pointer[func(context.Context) (sandbox.WorkerCapabilities, error)]

// SetWorkerCapabilityProvider installs the runner-backed probe used by every
// worker run. Nil clears it (tests then inject capabilities on the context).
func SetWorkerCapabilityProvider(fn func(context.Context) (sandbox.WorkerCapabilities, error)) {
	if fn == nil {
		workerCapabilityProvider.Store(nil)
		return
	}
	workerCapabilityProvider.Store(&fn)
}

var capabilityCache struct {
	mu   sync.Mutex
	view CapabilityView
	at   time.Time
}

const capabilityCacheTTL = 60 * time.Second

// ResolveWorkerCapabilities returns the capability set for this run. Precedence:
// explicit per-run context, then ARTEX_WORKER_COMMANDS override, then the live
// runner probe (cached briefly). Any failure is Known=false.
func ResolveWorkerCapabilities(ctx context.Context) CapabilityView {
	if ctx != nil {
		if caps, ok := WorkerCapabilitiesFromContext(ctx); ok {
			return applyCommandOverride(caps)
		}
	}
	probed := probeWorkerCapabilities(ctx)
	return applyCommandOverride(probed)
}

func probeWorkerCapabilities(ctx context.Context) CapabilityView {
	capabilityCache.mu.Lock()
	if time.Since(capabilityCache.at) < capabilityCacheTTL && capabilityCache.view.Source != "" {
		v := capabilityCache.view
		capabilityCache.mu.Unlock()
		return v
	}
	capabilityCache.mu.Unlock()
	provider := workerCapabilityProvider.Load()
	if provider == nil {
		if SandboxRequired() {
			return UnknownCapabilityView("worker capability probe is not wired in sandbox mode")
		}
		return probeLocalCapabilities(ctx)
	}
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	caps, err := (*provider)(pctx)
	var view CapabilityView
	if err != nil {
		view = UnknownCapabilityView("worker capability probe failed: " + err.Error())
	} else {
		view = CapabilityViewFromSandbox(caps)
		if !view.Known {
			view.Reason = caps.Error
		}
	}
	capabilityCache.mu.Lock()
	capabilityCache.view = view
	capabilityCache.at = time.Now()
	capabilityCache.mu.Unlock()
	return view
}

// probeLocalCapabilities is the non-sandbox fallback: the panel host is the
// worker host in local development, so inspect it directly instead of pretending
// all requirements are satisfied.
func probeLocalCapabilities(ctx context.Context) CapabilityView {
	caps := CapabilityView{Known: true, Commands: map[string]bool{}, Paths: map[string]bool{}, Env: map[string]bool{}, Details: map[string]string{}, Source: "local-probe"}
	cmds := []string{"bash", "sh", "curl", "wget", "git", "python3", "jq", "openssl", "nc", "ncat", "nmap", "sshpass", "ssh", "proxychains4", "httpx", "nuclei", "ffuf", "subfinder", "katana", "dnsx", "naabu", "sqlmap", "nikto", "whatweb", "wafw00f", "dalfox", "node", "npm", "tmux", "file", "perl", "dig", "unzip"}
	for _, name := range cmds {
		if _, err := exec.LookPath(name); err != nil {
			continue
		}
		ok := true
		switch name {
		case "nmap":
			out, _ := exec.CommandContext(ctx, "nmap", "--version").CombinedOutput()
			out2, _ := exec.CommandContext(ctx, "nmap", "--help").CombinedOutput()
			ok = strings.Contains(string(out)+string(out2), "ARTEX task-proxy")
		case "nuclei":
			out, err := exec.CommandContext(ctx, "nuclei", "-version").CombinedOutput()
			ok = err == nil && len(strings.TrimSpace(string(out))) > 0 && pathReadable("/opt/nuclei-templates")
		}
		if ok {
			caps.Commands[name] = true
		}
	}
	for _, p := range []string{"/app/skills", "/app/skills/api-recon/scripts/harvest_static.py", "/app/skills/api-recon/wordlists/api.txt", "/app/skills/js-reverse/scripts/js-automation", "/opt/wordlists", "/opt/wordlists/api.txt", "/opt/nuclei-templates", "/workspace"} {
		caps.Paths[p] = pathReadable(p)
	}
	for _, n := range []string{"WORDLISTS_DIR", "FFUF_WORDLISTS_DIR", "NUCLEI_TEMPLATES_DIR", "DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD", "NUCLEI_DISABLE_UPDATE_CHECK"} {
		caps.Env[n] = strings.TrimSpace(os.Getenv(n)) != ""
	}
	return caps
}

func pathReadable(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

var overrideLogged sync.Map

// applyCommandOverride implements the ARTEX_WORKER_COMMANDS contract:
//   - unset        → the probe is the source of truth;
//   - set to ""    → an explicitly empty command set (filters every
//     requires_commands skill), NOT "disable filtering";
//   - set to a list → explicit override/test injection; differences from the
//     probe are logged once so drift stays visible.
func applyCommandOverride(base CapabilityView) CapabilityView {
	raw, set := os.LookupEnv("ARTEX_WORKER_COMMANDS")
	if !set {
		return base
	}
	out := base
	out.Commands = map[string]bool{}
	out.Known = true
	out.Source = "env:ARTEX_WORKER_COMMANDS"
	for _, name := range strings.Split(raw, ",") {
		name = strings.TrimSpace(name)
		if name != "" {
			out.Commands[name] = true
		}
	}
	if base.Known {
		changed := []string{}
		for c := range base.Commands {
			if !out.Commands[c] {
				changed = append(changed, "-"+c)
			}
		}
		for c := range out.Commands {
			if !base.Commands[c] {
				changed = append(changed, "+"+c)
			}
		}
		if len(changed) > 0 {
			key := strings.Join(changed, ",")
			if _, seen := overrideLogged.LoadOrStore(key, true); !seen {
				log.Printf("[capabilities] ARTEX_WORKER_COMMANDS overrides probe image=%s: %s", base.ImageDigest, strings.Join(changed, " "))
			}
		}
	}
	return out
}

// SkillModeRequirement is a conditional branch of a skill (for example jar
// decompilation vs source review). The mode is selected by keywords in the
// intent/args; its requirements are added to the skill-level requirements.
type SkillModeRequirement struct {
	Name             string   `yaml:"name"`
	Keywords         []string `yaml:"keywords"`
	RequiresCommands []string `yaml:"requires_commands"`
	RequiresPaths    []string `yaml:"requires_paths"`
	RequiresMCPs     []string `yaml:"requires_mcps"`
	// Optional means the mode may be unavailable without hiding the base skill:
	// report the mode gap as a note and let the default procedure run.
	Optional bool `yaml:"optional"`
}

// SkillEvaluation is the shared preflight result used by the router, the Skill
// tool and the worker prompt.
type SkillEvaluation struct {
	OK      bool
	Missing []string
	Notes   []string
	Mode    string
}

// EvaluateSkill checks a skill against one capability set. requestText selects a
// conditional mode and is also what the Skill tool receives in args.
func EvaluateSkill(m SkillMeta, caps CapabilityView, requestText string) SkillEvaluation {
	ev := SkillEvaluation{OK: true}
	if !m.hasRequirements() {
		return ev
	}
	if !caps.Known {
		ev.OK = false
		ev.Missing = append(ev.Missing, "worker capabilities unknown (probe failed: "+firstNonEmpty(caps.Reason, "no probe")+")")
		return ev
	}
	missing := checkRequirements(caps, m.RequiresCommands, m.RequiresPaths, m.RequiresMCPs, m.RequiresTools)
	if len(m.Modes) > 0 {
		matched := matchingSkillModes(m.Modes, requestText)
		if len(matched) > 0 {
			requiredMissing := false
			for _, mode := range matched {
				mm := checkRequirements(caps, mode.RequiresCommands, mode.RequiresPaths, mode.RequiresMCPs, nil)
				if len(mm) == 0 {
					ev.Mode = mode.Name
					break
				}
				if mode.Optional {
					ev.Notes = append(ev.Notes, "mode "+mode.Name+" unavailable: "+strings.Join(mm, ", ")+"; continuing with the default procedure")
					continue
				}
				ev.Missing = append(ev.Missing, "mode "+mode.Name+": "+strings.Join(mm, ", "))
				requiredMissing = true
			}
			if requiredMissing && ev.Mode == "" {
				ev.OK = false
				return ev
			}
		} else {
			// No explicit mode requested: the skill default (source/static) mode
			// is usable when the base requirements pass; unavailable optional
			// modes are reported as notes so the model does not enter them.
			for _, mode := range m.Modes {
				mm := checkRequirements(caps, mode.RequiresCommands, mode.RequiresPaths, mode.RequiresMCPs, nil)
				if len(mm) > 0 {
					ev.Notes = append(ev.Notes, "mode "+mode.Name+" unavailable: "+strings.Join(mm, ", "))
				}
			}
		}
	}
	if len(missing) > 0 {
		ev.OK = false
		ev.Missing = append(ev.Missing, missing...)
	}
	return ev
}

func (m SkillMeta) hasRequirements() bool {
	if len(m.RequiresCommands) > 0 || len(m.RequiresPaths) > 0 || len(m.RequiresMCPs) > 0 || len(m.RequiresTools) > 0 {
		return true
	}
	for _, mode := range m.Modes {
		if len(mode.RequiresCommands) > 0 || len(mode.RequiresPaths) > 0 || len(mode.RequiresMCPs) > 0 {
			return true
		}
	}
	return false
}

func checkRequirements(caps CapabilityView, commands, paths, mcps, tools []string) []string {
	var missing []string
	for _, c := range commands {
		c = strings.TrimSpace(c)
		if c != "" && !caps.Commands[c] {
			missing = append(missing, "command "+c)
		}
	}
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p != "" && !caps.Paths[p] {
			missing = append(missing, "path "+p)
		}
	}
	for _, mcp := range mcps {
		mcp = strings.TrimSpace(mcp)
		if mcp != "" && !capabilityMCPAvailable(caps, mcp) {
			missing = append(missing, "mcp "+mcp)
		}
	}
	for _, tool := range tools {
		tool = strings.TrimSpace(tool)
		if tool != "" && !caps.NativeTools[tool] {
			missing = append(missing, "tool "+tool)
		}
	}
	return missing
}

func capabilityMCPAvailable(caps CapabilityView, name string) bool {
	if caps.MCPs[name] {
		return true
	}
	prefix := "mcp__" + name + "__"
	for k, ok := range caps.MCPs {
		if ok && (strings.HasPrefix(k, prefix) || strings.HasPrefix(k, name+"__") || k == "mcp__"+name) {
			return true
		}
	}
	return false
}

func matchingSkillModes(modes []SkillModeRequirement, text string) []SkillModeRequirement {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	low := strings.ToLower(text)
	var out []SkillModeRequirement
	for _, mode := range modes {
		for _, kw := range mode.Keywords {
			if kw = strings.ToLower(strings.TrimSpace(kw)); kw != "" && strings.Contains(low, kw) {
				out = append(out, mode)
				break
			}
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// WorkerCapabilityPrompt is the code-owned prompt block. It tells the model what
// the actual worker has instead of letting a stale template claim tools or paths.
func WorkerCapabilityPrompt(caps CapabilityView) string {
	var b strings.Builder
	b.WriteString("\n\n[Runtime worker capabilities — probed from the actual worker image; this block overrides any tool or path claim above]\n")
	if !caps.Known {
		b.WriteString("Capability probe unavailable: treat every command/path/skill prerequisite as UNKNOWN and do not claim a scan ran. Use only tools that fail loudly, and record a capability gap with needs_follow_up.\n")
		if caps.Reason != "" {
			fmt.Fprintf(&b, "Reason: %s\n", caps.Reason)
		}
		return b.String()
	}
	if len(caps.Commands) > 0 {
		fmt.Fprintf(&b, "Available commands: %s", strings.Join(sortedTrueKeys(caps.Commands), ", "))
		b.WriteString("\n")
	} else {
		b.WriteString("Available commands: none detected\n")
	}
	missing := []string{}
	for _, name := range []string{"nmap", "nuclei", "sqlmap", "ffuf", "httpx", "subfinder", "katana", "dalfox", "whatweb", "wafw00f", "nikto", "node"} {
		if !caps.Commands[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		fmt.Fprintf(&b, "Missing/ unusable tools: %s — do not invoke them and do not pretend their output exists.\n", strings.Join(missing, ", "))
	}
	wordlist := ""
	for _, p := range []string{"/opt/wordlists/api.txt", "/app/skills/api-recon/wordlists/api.txt"} {
		if caps.Paths[p] {
			wordlist = p
			break
		}
	}
	if wordlist != "" {
		fmt.Fprintf(&b, "Bundled wordlist readable: %s\n", wordlist)
	} else {
		b.WriteString("Bundled wordlist: NOT available in this worker. Do not call wordlist_run with /opt/wordlists/api.txt; use native enumeration or record a capability gap with needs_follow_up.\n")
	}
	if caps.Paths["/opt/nuclei-templates"] {
		b.WriteString("Nuclei templates readable: /opt/nuclei-templates\n")
	}
	return b.String()
}

func sortedTrueKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		if v {
			out = append(out, k)
		}
	}
	sortStrings(out)
	return out
}
