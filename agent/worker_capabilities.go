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
	"golang.org/x/sync/singleflight"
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
// read. A sandbox-required process is not enough: the CURRENT RUN must carry a
// task sandbox context. Standalone chat and planner runs have no task sandbox and
// must keep the panel path; giving them /app/skills would hand out a worker-image
// path they cannot read. Local (non-sandbox) development also keeps panelDir.
func SkillWorkerDir(ctx context.Context, panelDir string) string {
	if !SandboxRequired() || SandboxContextMissing(ctx) {
		return panelDir
	}
	return path.Join(WorkerSkillRoot(), filepath.Base(panelDir))
}

// CapabilityView is the agent-facing capability set: the probed image facts plus
// the native tools an assembled agent actually has. Known=false is a first-class
// state: every skill that declares a requirement is filtered rather than
// optimistically allowed.
type CapabilityView struct {
	ImageID        string
	ImageDigest    string
	Known          bool
	Commands       map[string]bool
	Paths          map[string]bool
	Env            map[string]bool
	NativeTools    map[string]bool
	MCPs           map[string]bool
	Details        map[string]string
	ProbedCommands map[string]bool // probe looked at this command (found or confirmed absent)
	ProbedPaths    map[string]bool // probe looked at this exact path (readable or denied)
	ProbedAt       time.Time
	Source         string
	Reason         string
}

// CapabilityViewFromSandbox converts the wire model.
func CapabilityViewFromSandbox(c sandbox.WorkerCapabilities) CapabilityView {
	return CapabilityView{
		ImageID:        c.ImageID,
		ImageDigest:    c.ImageDigest,
		Known:          c.Known,
		Commands:       cloneBoolMap(c.Commands),
		Paths:          cloneBoolMap(c.Paths),
		Env:            cloneBoolMap(c.Env),
		NativeTools:    cloneBoolMap(c.NativeTools),
		MCPs:           cloneBoolMap(c.MCPs),
		Details:        cloneStringMap(c.Details),
		ProbedCommands: cloneBoolMap(c.ProbedCommands),
		ProbedPaths:    cloneBoolMap(c.ProbedPaths),
		ProbedAt:       c.ProbedAt,
		Source:         "probe",
		Reason:         c.Error,
	}
}

func cloneBoolMap(in map[string]bool) map[string]bool {
	out := map[string]bool{}
	for k, v := range in {
		out[k] = v
	}
	return out
}

func unionBoolMaps(a, b map[string]bool) map[string]bool {
	out := cloneBoolMap(a)
	for k, v := range b {
		if v {
			out[k] = true
		}
	}
	return out
}

// mergeGateCapabilities keeps the current run's Commands/Paths (the probe facts
// for THIS worker) while preserving host-assembled MCPs and native tools. The
// gate is constructed before the worker run context exists; replacing it wholesale
// loses those namespaces and makes requires_mcps/requires_tools fail falsely.
func mergeGateCapabilities(run, gate CapabilityView) CapabilityView {
	out := run
	out.MCPs = unionBoolMaps(run.MCPs, gate.MCPs)
	out.NativeTools = unionBoolMaps(run.NativeTools, gate.NativeTools)
	if out.ImageID == "" {
		out.ImageID = gate.ImageID
	}
	if out.ImageDigest == "" {
		out.ImageDigest = gate.ImageDigest
	}
	if out.ProbedAt.IsZero() {
		out.ProbedAt = gate.ProbedAt
	}
	if out.Reason == "" {
		out.Reason = gate.Reason
	}
	runSource := strings.TrimSpace(run.Source)
	gateSource := strings.TrimSpace(gate.Source)
	switch {
	case runSource == "":
		out.Source = gateSource
	case gateSource != "" && gateSource != runSource:
		out.Source = runSource + "+gate:" + gateSource
	default:
		out.Source = runSource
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
		Known:          false,
		Commands:       map[string]bool{},
		Paths:          map[string]bool{},
		Env:            map[string]bool{},
		Details:        map[string]string{},
		ProbedCommands: map[string]bool{},
		ProbedPaths:    map[string]bool{},
		Source:         "unknown",
		Reason:         reason,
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
	invalidateWorkerCapabilityCache()
	if fn == nil {
		workerCapabilityProvider.Store(nil)
		return
	}
	workerCapabilityProvider.Store(&fn)
}

const (
	capabilityCacheTTL     = 60 * time.Second
	capabilityProbeTimeout = 120 * time.Second
)

type capabilityCacheEntry struct {
	view CapabilityView
	at   time.Time
}

var capabilityCache struct {
	mu      sync.Mutex
	entries map[string]capabilityCacheEntry
}

var capabilityProbeGroup singleflight.Group

func workerImageHint() string {
	return strings.TrimSpace(os.Getenv("ARTEX_WORKER_IMAGE")) + "|" + strings.TrimSpace(os.Getenv("ARTEX_WORKER_IMAGE_DIGEST"))
}

// capabilityLookupKey scopes a cached probe to the provider, the explicit
// ARTEX_WORKER_COMMANDS override, and any configured image identity hint. The
// result's own ImageID/ImageDigest are checked again before a hit is returned,
// so two worker images can never share one slot.
func capabilityLookupKey(provider *func(context.Context) (sandbox.WorkerCapabilities, error)) string {
	providerKey := "local"
	if provider != nil {
		providerKey = fmt.Sprintf("provider:%p", provider)
	}
	return strings.Join([]string{
		"v=" + sandbox.CapabilityProbeVersion,
		"provider=" + providerKey,
		"image=" + workerImageHint(),
		"override=" + strings.TrimSpace(os.Getenv("ARTEX_WORKER_COMMANDS")),
	}, "|")
}

func capabilityCacheGet(key, hint string) (CapabilityView, bool) {
	capabilityCache.mu.Lock()
	defer capabilityCache.mu.Unlock()
	entry, ok := capabilityCache.entries[key]
	if !ok || !entry.view.Known || time.Since(entry.at) >= capabilityCacheTTL {
		if ok {
			delete(capabilityCache.entries, key)
		}
		return CapabilityView{}, false
	}
	if hint != "" {
		id, digest := splitImageHint(hint)
		if (id != "" && entry.view.ImageID != "" && id != entry.view.ImageID) ||
			(digest != "" && entry.view.ImageDigest != "" && digest != entry.view.ImageDigest) {
			return CapabilityView{}, false
		}
	}
	return entry.view, true
}

func splitImageHint(hint string) (string, string) {
	parts := strings.SplitN(hint, "|", 2)
	if len(parts) == 2 {
		return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	}
	return strings.TrimSpace(hint), ""
}

func capabilityCacheSet(key string, view CapabilityView) {
	if !view.Known {
		return // failures (timeouts, runner errors, incomplete probe output) are not cached
	}
	capabilityCache.mu.Lock()
	if capabilityCache.entries == nil {
		capabilityCache.entries = map[string]capabilityCacheEntry{}
	}
	capabilityCache.entries[key] = capabilityCacheEntry{view: view, at: time.Now()}
	capabilityCache.mu.Unlock()
}

func invalidateWorkerCapabilityCache() {
	capabilityCache.mu.Lock()
	capabilityCache.entries = nil
	capabilityCache.mu.Unlock()
}

// ResolveWorkerCapabilities returns the capability set for this run. Precedence:
// explicit per-run context, then ARTEX_WORKER_COMMANDS override, then the live
// runner probe (cached by image/provider scope). A run with no task sandbox
// context must not borrow the worker image's capability view.
func ResolveWorkerCapabilities(ctx context.Context) CapabilityView {
	if ctx != nil {
		if caps, ok := WorkerCapabilitiesFromContext(ctx); ok {
			return applyCommandOverride(caps)
		}
		if SandboxContextMissing(ctx) {
			return UnknownCapabilityView("no task sandbox context for this run; worker-image capabilities do not apply")
		}
	} else if SandboxRequired() {
		return UnknownCapabilityView("no task sandbox context for this run; worker-image capabilities do not apply")
	}
	probed := probeWorkerCapabilities(ctx)
	return applyCommandOverride(probed)
}

func probeWorkerCapabilities(ctx context.Context) CapabilityView {
	if ctx == nil {
		ctx = context.Background()
	}
	provider := workerCapabilityProvider.Load()
	if provider == nil && SandboxRequired() {
		return UnknownCapabilityView("worker capability probe is not wired in sandbox mode")
	}
	key := capabilityLookupKey(provider)
	hint := workerImageHint()
	if cached, ok := capabilityCacheGet(key, hint); ok {
		return cached
	}
	v, _, _ := capabilityProbeGroup.Do(key, func() (any, error) {
		// Another goroutine may have finished between the first check and the
		// singleflight entry.
		if cached, ok := capabilityCacheGet(key, hint); ok {
			return cached, nil
		}
		if provider == nil {
			view := probeLocalCapabilities(ctx)
			capabilityCacheSet(key, view)
			return view, nil
		}
		pctx, cancel := context.WithTimeout(ctx, capabilityProbeTimeout)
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
		capabilityCacheSet(key, view)
		return view, nil
	})
	return v.(CapabilityView)
}

// probeLocalCapabilities is the non-sandbox fallback: the panel host is the
// worker host in local development, so inspect it directly instead of pretending
// all requirements are satisfied.
func probeLocalCapabilities(ctx context.Context) CapabilityView {
	caps := CapabilityView{
		Known: true, Commands: map[string]bool{}, Paths: map[string]bool{}, Env: map[string]bool{},
		Details: map[string]string{}, ProbedCommands: map[string]bool{}, ProbedPaths: map[string]bool{},
		Source: "local-probe",
	}
	for _, name := range sandbox.ProbeCommands() {
		caps.ProbedCommands[name] = true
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
		case "playwright-cli":
			out, err := exec.CommandContext(ctx, "playwright-cli", "--version").CombinedOutput()
			ok = err == nil && strings.TrimSpace(string(out)) != ""
		}
		if ok {
			caps.Commands[name] = true
		}
	}
	for _, p := range sandbox.ProbePaths() {
		caps.Paths[p] = pathReadable(p)
		caps.ProbedPaths[p] = true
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
	out.ProbedCommands = map[string]bool{}
	out.Source = "env:ARTEX_WORKER_COMMANDS"
	if base.Source != "" && base.Source != "unknown" {
		out.Source += "+" + base.Source
	}
	// The override only supplies command facts. It does not make paths or MCPs
	// known: an unknown base stays unknown, so a skill that requires a path/MCP
	// remains filtered until a real probe supplies those facts.
	out.Known = base.Known
	for _, name := range strings.Split(raw, ",") {
		name = strings.TrimSpace(name)
		if name != "" {
			out.Commands[name] = true
			out.ProbedCommands[name] = true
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
	OK         bool
	Missing    []string
	Unverified []string
	Notes      []string
	Mode       string
}

// EvaluateSkill checks a skill against one capability set. requestText selects a
// conditional mode and is also what the Skill tool receives in args. Missing
// means "the probe confirmed this is absent"; Unverified means "the probe never
// covered this requirement". Both fail closed, but the gate/prompt can tell the
// model which kind of gap it is looking at.
func EvaluateSkill(m SkillMeta, caps CapabilityView, requestText string) SkillEvaluation {
	ev := SkillEvaluation{OK: true}
	if !m.hasRequirements() {
		return ev
	}
	missing, unverified := checkRequirementsDetailed(caps, m.RequiresCommands, m.RequiresPaths, m.RequiresMCPs, m.RequiresTools)
	ev.Missing = append(ev.Missing, missing...)
	ev.Unverified = append(ev.Unverified, unverified...)
	if len(m.Modes) > 0 {
		matched := matchingSkillModes(m.Modes, requestText)
		if len(matched) > 0 {
			usableMode := ""
			var missingModes []string
			var unverifiedModes []string
			var optionalNotes []string
			for _, mode := range matched {
				mm, mu := checkRequirementsDetailed(caps, mode.RequiresCommands, mode.RequiresPaths, mode.RequiresMCPs, nil)
				detail := strings.Join(append(append([]string{}, mm...), mu...), ", ")
				if len(mm) == 0 && len(mu) == 0 {
					if usableMode == "" {
						usableMode = mode.Name
					}
					continue
				}
				if mode.Optional {
					optionalNotes = append(optionalNotes, "mode "+mode.Name+" unavailable: "+detail+"; continuing with the default procedure")
					continue
				}
				if len(mm) > 0 {
					missingModes = append(missingModes, "mode "+mode.Name+": "+detail)
				} else {
					unverifiedModes = append(unverifiedModes, "mode "+mode.Name+": "+detail)
				}
			}
			ev.Mode = usableMode
			ev.Notes = append(ev.Notes, optionalNotes...)
			// A required mode that is missing must stay visible even when another
			// matched mode is usable. Do not let the successful branch swallow it.
			for _, note := range missingModes {
				ev.Notes = append(ev.Notes, "required "+note)
			}
			for _, note := range unverifiedModes {
				ev.Notes = append(ev.Notes, "required "+note+" (probe has no coverage)")
			}
			// All matched modes optional and unavailable => the base/default
			// procedure remains usable. Only a required mode is blocking.
			if usableMode == "" && (len(missingModes) > 0 || len(unverifiedModes) > 0) {
				ev.OK = false
				ev.Missing = append(ev.Missing, missingModes...)
				ev.Unverified = append(ev.Unverified, unverifiedModes...)
			}
		} else {
			// No explicit mode requested: the skill default (source/static) mode
			// is usable when the base requirements pass; unavailable modes are
			// reported as notes so the model does not enter them.
			for _, mode := range m.Modes {
				mm, mu := checkRequirementsDetailed(caps, mode.RequiresCommands, mode.RequiresPaths, mode.RequiresMCPs, nil)
				detail := strings.Join(append(append([]string{}, mm...), mu...), ", ")
				if detail != "" {
					ev.Notes = append(ev.Notes, "mode "+mode.Name+" unavailable: "+detail)
				}
			}
		}
	}
	if len(ev.Missing) > 0 || len(ev.Unverified) > 0 {
		ev.OK = false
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
	missing, unverified := checkRequirementsDetailed(caps, commands, paths, mcps, tools)
	return append(missing, unverified...)
}

func checkRequirementsDetailed(caps CapabilityView, commands, paths, mcps, tools []string) (missing, unverified []string) {
	commandKnown := caps.Known || len(caps.ProbedCommands) > 0 || len(caps.Commands) > 0
	for _, c := range commands {
		c = strings.TrimSpace(c)
		if c == "" || caps.Commands[c] {
			continue
		}
		if caps.ProbedCommands[c] || commandKnown {
			missing = append(missing, "command "+c)
		} else {
			unverified = append(unverified, "command "+c)
		}
	}
	pathKnown := caps.Known || len(caps.ProbedPaths) > 0 || len(caps.Paths) > 0
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		ok, covered := capabilityPathState(caps, p)
		if ok {
			continue
		}
		if covered || pathKnown {
			missing = append(missing, "path "+p)
		} else {
			unverified = append(unverified, "path "+p)
		}
	}
	mcpKnown := caps.Known || len(caps.MCPs) > 0
	for _, mcp := range mcps {
		mcp = strings.TrimSpace(mcp)
		if mcp == "" || capabilityMCPAvailable(caps, mcp) {
			continue
		}
		if mcpKnown {
			missing = append(missing, "mcp "+mcp)
		} else {
			unverified = append(unverified, "mcp "+mcp)
		}
	}
	toolKnown := caps.Known || len(caps.NativeTools) > 0
	for _, tool := range tools {
		tool = strings.TrimSpace(tool)
		if tool == "" || caps.NativeTools[tool] {
			continue
		}
		if toolKnown {
			missing = append(missing, "tool "+tool)
		} else {
			unverified = append(unverified, "tool "+tool)
		}
	}
	return missing, unverified
}

// capabilityPathState answers "is this path available?" and "did the probe
// actually cover it?". A readable /app/skills parent is enough for a skill file
// beneath it (the worker image exposes the whole tree), while an explicitly
// probed path or parent gives a definitive negative.
func capabilityPathState(caps CapabilityView, p string) (available, covered bool) {
	p = path.Clean(strings.TrimSpace(p))
	if p == "." || p == "/" {
		return false, false
	}
	if caps.Paths[p] {
		return true, true
	}
	for parent, ok := range caps.Paths {
		if ok && workerPathUnder(parent, p) {
			return true, true
		}
	}
	if caps.ProbedPaths[p] {
		return false, true
	}
	for parent, ok := range caps.ProbedPaths {
		if !ok && workerPathUnder(parent, p) {
			return false, true
		}
	}
	return false, caps.Known || len(caps.ProbedPaths) > 0 || len(caps.Paths) > 0
}

func workerPathUnder(parent, target string) bool {
	parent = path.Clean(strings.TrimSpace(parent))
	target = path.Clean(strings.TrimSpace(target))
	if parent == "." || parent == "/" || parent == "" || target == "" {
		return false
	}
	return target == parent || strings.HasPrefix(target, parent+"/")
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
// metas are the visible skills; the missing list is generated from THEIR declared
// requirements, not from a hard-coded tool list.
func WorkerCapabilityPrompt(caps CapabilityView, skillMetaSets ...[]SkillMeta) string {
	var metas []SkillMeta
	if len(skillMetaSets) > 0 {
		metas = skillMetaSets[0]
	}
	var b strings.Builder
	b.WriteString("\n\n[Runtime worker capabilities — runtime capability facts take precedence over any skill body, plan, or template (运行期能力事实优先于任何技能正文、计划和模板)]\n")
	hasFacts := caps.Known || len(caps.Commands) > 0 || len(caps.Paths) > 0 || len(caps.ProbedCommands) > 0 || len(caps.ProbedPaths) > 0
	if !hasFacts {
		b.WriteString("Capability probe unavailable: treat every command/path/skill prerequisite as UNKNOWN and do not claim a scan ran. Use only tools that fail loudly, and record a capability gap with needs_follow_up.\n")
		if caps.Reason != "" {
			fmt.Fprintf(&b, "Reason: %s\n", caps.Reason)
		}
		return b.String()
	}
	if strings.Contains(caps.Source, "ARTEX_WORKER_COMMANDS") {
		b.WriteString("Command availability source: ARTEX_WORKER_COMMANDS override (explicit operator/test injection), NOT an image probe. Path and MCP facts, where shown, come from the recorded probe; where absent they remain unknown.\n")
	} else if caps.Source != "" {
		fmt.Fprintf(&b, "Capability source: %s", caps.Source)
		if caps.ImageDigest != "" {
			fmt.Fprintf(&b, " image=%s", caps.ImageDigest)
		} else if caps.ImageID != "" {
			fmt.Fprintf(&b, " image_id=%s", caps.ImageID)
		}
		b.WriteString("\n")
	}
	if caps.Reason != "" && !caps.Known {
		fmt.Fprintf(&b, "Capability probe note: %s\n", caps.Reason)
	}
	if len(caps.Commands) > 0 {
		fmt.Fprintf(&b, "Available commands: %s\n", strings.Join(sortedTrueKeys(caps.Commands), ", "))
	} else if len(caps.ProbedCommands) > 0 {
		b.WriteString("Available commands: none detected by the probe\n")
	}
	if gaps := declaredCapabilityGaps(caps, metas); len(gaps) > 0 {
		fmt.Fprintf(&b, "Missing or unverified skill prerequisites: %s\n", strings.Join(gaps, ", "))
		b.WriteString("A prerequisite marked (not covered by probe) is not a confirmed absence, but it is not usable as a capability fact. Every skill-body reference to a missing or unprobed tool/path must be recorded as needs_follow_up; never fabricate its output.\n")
	}
	wordlists := readableWordlists(caps)
	if len(wordlists) > 0 {
		fmt.Fprintf(&b, "Readable wordlists: %s\n", strings.Join(wordlists, ", "))
	} else {
		b.WriteString("Bundled wordlist: none of the known wordlists (api/common/params/subdomains) is confirmed readable. Do not call wordlist_run with a guessed path; use native enumeration or record a capability gap with needs_follow_up.\n")
	}
	if caps.Paths["/opt/nuclei-templates"] {
		b.WriteString("Nuclei templates readable: /opt/nuclei-templates\n")
	}
	b.WriteString("If a skill body names a tool/path that is not listed as available, do not pretend it ran; record needs_follow_up and use a confirmed capability or stop.\n")
	return b.String()
}

func readableWordlists(caps CapabilityView) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, p := range []string{
		"/opt/wordlists/api.txt", "/opt/wordlists/common.txt",
		"/opt/wordlists/params.txt", "/opt/wordlists/subdomains.txt",
		"/app/skills/api-recon/wordlists/api.txt",
	} {
		if caps.Paths[p] {
			add(p)
		}
	}
	// Also accept any other readable .txt whose path is inside a wordlists/
	// directory. This mirrors the glob-like behavior of real deployments where
	// operators add custom wordlists under /opt/wordlists.
	var extra []string
	for p, ok := range caps.Paths {
		if ok && strings.Contains(p, "/wordlists/") && strings.HasSuffix(strings.ToLower(p), ".txt") {
			extra = append(extra, p)
		}
	}
	sortStrings(extra)
	for _, p := range extra {
		add(p)
	}
	if len(out) == 0 && caps.Paths["/opt/wordlists"] {
		add("/opt/wordlists (directory readable; exact file list not probed)")
	}
	return out
}

func declaredCapabilityGaps(caps CapabilityView, metas []SkillMeta) []string {
	seen := map[string]bool{}
	var out []string
	add := func(kind, name string) {
		if name == "" {
			return
		}
		key := kind + "\x00" + name
		if seen[key] {
			return
		}
		seen[key] = true
		switch kind {
		case "command":
			if caps.Commands[name] {
				return
			}
			if caps.ProbedCommands[name] || caps.Known {
				out = append(out, "command "+name+" (confirmed missing)")
			} else {
				out = append(out, "command "+name+" (not covered by probe)")
			}
		case "path":
			ok, covered := capabilityPathState(caps, name)
			if ok {
				return
			}
			if covered || caps.Known || len(caps.Paths) > 0 || len(caps.ProbedPaths) > 0 {
				out = append(out, "path "+name+" (confirmed missing)")
			} else {
				out = append(out, "path "+name+" (not covered by probe)")
			}
		case "mcp":
			if capabilityMCPAvailable(caps, name) {
				return
			}
			if caps.Known || len(caps.MCPs) > 0 {
				out = append(out, "mcp "+name+" (confirmed missing)")
			} else {
				out = append(out, "mcp "+name+" (not covered by probe)")
			}
		case "tool":
			if caps.NativeTools[name] {
				return
			}
			if caps.Known || len(caps.NativeTools) > 0 {
				out = append(out, "tool "+name+" (confirmed missing)")
			} else {
				out = append(out, "tool "+name+" (not covered by probe)")
			}
		}
	}
	for _, m := range metas {
		for _, c := range m.RequiresCommands {
			add("command", strings.TrimSpace(c))
		}
		for _, p := range m.RequiresPaths {
			add("path", strings.TrimSpace(p))
		}
		for _, mcp := range m.RequiresMCPs {
			add("mcp", strings.TrimSpace(mcp))
		}
		for _, tool := range m.RequiresTools {
			add("tool", strings.TrimSpace(tool))
		}
		for _, mode := range m.Modes {
			for _, c := range mode.RequiresCommands {
				add("command", strings.TrimSpace(c))
			}
			for _, p := range mode.RequiresPaths {
				add("path", strings.TrimSpace(p))
			}
			for _, mcp := range mode.RequiresMCPs {
				add("mcp", strings.TrimSpace(mcp))
			}
		}
	}
	// If no skill metadata was supplied, still surface functional-probe misses
	// that carry a concrete detail (nmap wrapper, nuclei templates, ...).
	if len(metas) == 0 {
		for _, name := range sortedStringKeys(caps.Details) {
			if strings.HasPrefix(name, "missing:") {
				add("command", strings.TrimPrefix(name, "missing:"))
			}
		}
	}
	return out
}

func sortedStringKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sortStrings(out)
	return out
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
