package sandbox

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// NativeToolProbe is one tool the native capability probe found, either in the
// configured tool directory or on the host PATH.
type NativeToolProbe struct {
	Name      string `json:"name"`
	Path      string `json:"path,omitempty"`
	Source    string `json:"source"`
	Available bool   `json:"available"`
}

// WorkerCapabilities is the runtime truth about the image a task worker runs.
// It is produced by probing an actual container from the same image, never by a
// static table: the code-side command list drifted from the deployed image once
// already and that is the bug this type exists to prevent.
type WorkerCapabilities struct {
	ImageID     string          `json:"image_id,omitempty"`
	ImageDigest string          `json:"image_digest,omitempty"`
	Known       bool            `json:"known"`
	Commands    map[string]bool `json:"commands,omitempty"`
	Paths       map[string]bool `json:"paths,omitempty"`
	Env         map[string]bool `json:"env,omitempty"`
	NativeTools map[string]bool `json:"native_tools,omitempty"`
	MCPs        map[string]bool `json:"mcps,omitempty"`
	// ProbedCommands / ProbedPaths distinguish "the probe checked and found it
	// missing" from "the probe never looked at this requirement". A false value
	// in Commands/Paths alone is not enough to call a requirement missing: many
	// skill requirements are dynamic (playwright-cli, runtime_harvest.js).
	ProbedCommands map[string]bool   `json:"probed_commands,omitempty"`
	ProbedPaths    map[string]bool   `json:"probed_paths,omitempty"`
	Details        map[string]string `json:"details,omitempty"`
	ProbedAt       time.Time         `json:"probed_at,omitempty"`
	Error          string            `json:"error,omitempty"`

	// Native-only fields. Docker and Kubernetes probes leave them zero, so
	// omitempty keeps their capability JSON unchanged.
	HomeMode     string            `json:"home_mode,omitempty"`
	ProxyMode    string            `json:"proxy_mode,omitempty"`
	ToolDir      string            `json:"tool_dir,omitempty"`
	ToolDirReady bool              `json:"tool_dir_ready,omitempty"`
	DiskLimitMB  int               `json:"disk_limit_mb,omitempty"`
	Tools        []NativeToolProbe `json:"tools,omitempty"`
	// PtySupported reports whether Exec with Pty=true attaches a real
	// pseudo-terminal on this backend. The native probe fills it per platform;
	// Docker and Kubernetes probes leave it false, so omitempty keeps their
	// capability JSON unchanged.
	PtySupported bool `json:"pty_supported,omitempty"`
}

// CapabilityProbeVersion is part of the cache key: a changed probe script
// invalidates every cached result even when the image digest is unchanged.
const CapabilityProbeVersion = "v2"

// ProbeCommands and ProbePaths are the single source of truth shared by the
// shell probe, the parser tests, and the skill-requirement contract test.
func ProbeCommands() []string {
	return []string{
		"bash", "sh", "curl", "wget", "git", "python3", "pip3", "jq", "openssl",
		"nc", "ncat", "nmap", "sshpass", "ssh", "proxychains4", "httpx", "nuclei",
		"ffuf", "subfinder", "katana", "dnsx", "naabu", "sqlmap", "nikto",
		"whatweb", "wafw00f", "dalfox", "node", "npm", "npx", "playwright-cli",
		"java", "jar", "go", "ruby", "php", "dotnet", "jwt_tool", "kiterunner",
		"ysoserial", "phpggc", "gau", "commix", "sstimap", "bbot", "tmux", "file", "perl", "dig", "unzip",
	}
}

func ProbePaths() []string {
	return []string{
		"/app/skills",
		"/app/skills/api-recon",
		"/app/skills/api-recon/scripts",
		"/app/skills/api-recon/scripts/harvest_static.py",
		"/app/skills/api-recon/scripts/spider_mpa.py",
		"/app/skills/api-recon/scripts/runtime_harvest.js",
		"/app/skills/api-recon/scripts/preload.js",
		"/app/skills/api-recon/wordlists",
		"/app/skills/api-recon/wordlists/api.txt",
		"/app/skills/js-reverse",
		"/app/skills/js-reverse/scripts",
		"/app/skills/js-reverse/scripts/js-automation",
		"/opt/wordlists",
		"/opt/wordlists/api.txt",
		"/opt/wordlists/common.txt",
		"/opt/wordlists/params.txt",
		"/opt/wordlists/subdomains.txt",
		"/opt/nuclei-templates",
		"/opt/sqlmap/sqlmap.py",
		"/opt/nikto/program/nikto.pl",
		"/opt/commix/commix.py",
		"/opt/sstimap/sstimap.py",
		"/opt/ysoserial/ysoserial.jar",
		"/opt/phpggc",
		"/usr/local/bin/nmap",
		"/workspace",
	}
}

// capabilityProbeScript is POSIX sh run inside a one-shot, no-network, read-only
// container from the worker image. It prints a line protocol the Go parser reads:
//
//	C <name> <rc> <text>   command lookup / raw output
//	F <name> <0|1> <text>  functional check
//	P <path> <0|1>         path readable
//	E <name> <0|1>         environment variable set
const capabilityProbeTemplate = `
echo "ARTEX_PROBE v2"
c() {
  if p=$(command -v "$1" 2>/dev/null); then printf "C %s 0 %s\n" "$1" "$p"; else printf "C %s 127 not-found\n" "$1"; fi
}
f() {
  name=$1; shift
  out=$("$@" 2>&1); rc=$?
  out=$(printf "%s" "$out" | tr "\n\r" "  " | cut -c1-200)
  printf "F %s %s %s\n" "$name" "$rc" "$out"
}
for cmd in __COMMANDS__; do c "$cmd"; done
if command -v nmap >/dev/null 2>&1; then
  o=$(nmap --version 2>&1; nmap --help 2>&1)
  if printf "%s" "$o" | grep -q "ARTEX task-proxy"; then printf "F nmap_proxy 0 artex-task-proxy\n"; else printf "F nmap_proxy 1 stock-nmap-no-proxy-wrapper\n"; fi
else printf "F nmap_proxy 127 missing\n"; fi
if command -v nuclei >/dev/null 2>&1; then f nuclei nuclei -version; else printf "F nuclei 127 missing\n"; fi
if command -v sqlmap >/dev/null 2>&1; then f sqlmap sqlmap --version; else printf "F sqlmap 127 missing\n"; fi
if command -v ffuf >/dev/null 2>&1; then f ffuf ffuf -V; else printf "F ffuf 127 missing\n"; fi
if command -v httpx >/dev/null 2>&1; then f httpx httpx -version; else printf "F httpx 127 missing\n"; fi
if command -v subfinder >/dev/null 2>&1; then f subfinder subfinder -version; else printf "F subfinder 127 missing\n"; fi
if command -v katana >/dev/null 2>&1; then f katana katana -version; else printf "F katana 127 missing\n"; fi
if command -v dnsx >/dev/null 2>&1; then f dnsx dnsx -version; else printf "F dnsx 127 missing\n"; fi
if command -v naabu >/dev/null 2>&1; then f naabu naabu -version; else printf "F naabu 127 missing\n"; fi
if command -v dalfox >/dev/null 2>&1; then f dalfox dalfox --version; else printf "F dalfox 127 missing\n"; fi
if command -v nikto >/dev/null 2>&1; then f nikto nikto -Version; else printf "F nikto 127 missing\n"; fi
if command -v whatweb >/dev/null 2>&1; then f whatweb whatweb --version; else printf "F whatweb 127 missing\n"; fi
if command -v wafw00f >/dev/null 2>&1; then f wafw00f wafw00f -h; else printf "F wafw00f 127 missing\n"; fi
if command -v node >/dev/null 2>&1; then f node node --version; else printf "F node 127 missing\n"; fi
if command -v playwright-cli >/dev/null 2>&1; then printf "F playwright-cli 0 present\n"; else printf "F playwright-cli 127 missing\n"; fi
if command -v python3 >/dev/null 2>&1; then f python3 python3 --version; else printf "F python3 127 missing\n"; fi
if command -v jq >/dev/null 2>&1; then f jq jq --version; else printf "F jq 127 missing\n"; fi
if command -v curl >/dev/null 2>&1; then f curl curl --version; else printf "F curl 127 missing\n"; fi
if command -v proxychains4 >/dev/null 2>&1; then
  PC=/workspace/.artex-probe-pc.conf
  if printf "strict_chain\nproxy_dns\n[ProxyList]\nsocks5 127.0.0.1 1080\n" > "$PC" 2>/dev/null && [ -r "$PC" ] && rm -f "$PC"; then printf "F proxychains_config 0 workspace-writable\n"; else printf "F proxychains_config 1 workspace-not-writable\n"; fi
else printf "F proxychains_config 127 missing\n"; fi
for p in __PATHS__; do
  if [ -r "$p" ]; then printf "P %s 1\n" "$p"; else printf "P %s 0\n" "$p"; fi
done
for e in WORDLISTS_DIR FFUF_WORDLISTS_DIR NUCLEI_TEMPLATES_DIR DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD NUCLEI_DISABLE_UPDATE_CHECK; do
  eval "v=\${$e:-}"
  if [ -n "$v" ]; then printf "E %s 1\n" "$e"; else printf "E %s 0\n" "$e"; fi
done
echo "ARTEX_PROBE_END"
`

var capabilityProbeScript = strings.NewReplacer(
	"__COMMANDS__", strings.Join(ProbeCommands(), " "),
	"__PATHS__", strings.Join(ProbePaths(), " "),
).Replace(capabilityProbeTemplate)

// capabilityFunctional maps a command to the functional check that must pass
// before the command counts as available.
var capabilityFunctional = map[string]string{
	"nmap":         "nmap_proxy",
	"nuclei":       "nuclei",
	"sqlmap":       "sqlmap",
	"ffuf":         "ffuf",
	"httpx":        "httpx",
	"subfinder":    "subfinder",
	"katana":       "katana",
	"dnsx":         "dnsx",
	"naabu":        "naabu",
	"dalfox":       "dalfox",
	"nikto":        "nikto",
	"whatweb":      "whatweb",
	"wafw00f":      "wafw00f",
	"node":         "node",
	"python3":      "python3",
	"jq":           "jq",
	"curl":         "curl",
	"proxychains4": "proxychains_config",
}

// ParseCapabilityProbe parses the probe line protocol. Output text is kept in
// Details so a failure can be explained without trusting the exit code alone.
func ParseCapabilityProbe(stdout, stderr string) WorkerCapabilities {
	caps := WorkerCapabilities{
		Known:          false,
		Commands:       map[string]bool{},
		Paths:          map[string]bool{},
		Env:            map[string]bool{},
		Details:        map[string]string{},
		ProbedCommands: map[string]bool{},
		ProbedPaths:    map[string]bool{},
		ProbedAt:       time.Now().UTC(),
	}
	lookup := map[string]bool{}
	funcOK := map[string]bool{}
	funcDetail := map[string]string{}
	sawEnd := false
	for _, line := range strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line == "ARTEX_PROBE_END" {
			sawEnd = true
			continue
		}
		parts := strings.SplitN(line, " ", 4)
		if len(parts) < 3 {
			continue
		}
		switch parts[0] {
		case "C":
			name, rc := parts[1], parts[2]
			caps.ProbedCommands[name] = true
			if rc == "0" {
				lookup[name] = true
				if len(parts) > 3 {
					caps.Details["cmd:"+name] = parts[3]
				}
			}
		case "F":
			name, rc := parts[1], parts[2]
			detail := ""
			if len(parts) > 3 {
				detail = parts[3]
			}
			funcOK[name] = rc == "0"
			funcDetail[name] = detail
			caps.Details["func:"+name] = detail
		case "P":
			path, ok := parts[1], parts[2] == "1"
			caps.Paths[path] = ok
			caps.ProbedPaths[path] = true
		case "E":
			name, ok := parts[1], parts[2] == "1"
			caps.Env[name] = ok
		}
	}
	if !sawEnd {
		caps.Error = "probe output incomplete"
		if strings.TrimSpace(stderr) != "" {
			caps.Error += ": " + strings.TrimSpace(stderr)
		}
		return caps
	}
	for name := range lookup {
		if fn, ok := capabilityFunctional[name]; ok {
			if !funcOK[fn] {
				caps.Details["missing:"+name] = funcDetail[fn]
				continue
			}
		}
		caps.Commands[name] = true
	}
	// nmap only counts when the functional check proved the ARTEX proxy wrapper.
	if funcOK["nmap_proxy"] {
		caps.Commands["nmap"] = true
	} else {
		delete(caps.Commands, "nmap")
		if lookup["nmap"] {
			caps.Details["missing:nmap"] = funcDetail["nmap_proxy"]
		}
	}
	// nuclei is only usable with its template tree: the binary alone cannot run a
	// scan without templates, and a stale NUCLEI_TEMPLATES_DIR must not count.
	if lookup["nuclei"] && funcOK["nuclei"] && !caps.Paths["/opt/nuclei-templates"] {
		delete(caps.Commands, "nuclei")
		caps.Details["missing:nuclei"] = "template tree /opt/nuclei-templates unreadable"
	}
	caps.Known = true
	return caps
}

// UnknownCapabilities is the conservative value used when no probe ran: an empty,
// Known=false set that makes every skill with a requirement unavailable.
func UnknownCapabilities(reason string) WorkerCapabilities {
	return WorkerCapabilities{
		Known:          false,
		Commands:       map[string]bool{},
		Paths:          map[string]bool{},
		Env:            map[string]bool{},
		Details:        map[string]string{},
		ProbedCommands: map[string]bool{},
		ProbedPaths:    map[string]bool{},
		Error:          reason,
	}
}

func imageDigestFromRef(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	if i := strings.Index(ref, "@sha256:"); i >= 0 {
		return ref[i+1:]
	}
	if i := strings.Index(ref, "sha256:"); i >= 0 {
		return ref[i:]
	}
	return ""
}

// CapabilityCache caches probe results by image digest (and probe version).
type CapabilityCache struct {
	mu      sync.Mutex
	entries map[string]WorkerCapabilities
	tags    map[string]string // imageRef -> concrete cache key, so a tag hit still points at an identity-keyed entry
}

func NewCapabilityCache() *CapabilityCache {
	return &CapabilityCache{entries: map[string]WorkerCapabilities{}, tags: map[string]string{}}
}

func (c *CapabilityCache) key(imageID, imageRef string) string {
	k := strings.TrimSpace(imageID)
	if k == "" {
		k = "ref:" + imageRef
	}
	return CapabilityProbeVersion + "|" + k
}

func (c *CapabilityCache) Get(imageID, imageRef string) (WorkerCapabilities, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := c.key(imageID, imageRef)
	if imageID == "" {
		if concrete, ok := c.tags["ref:"+imageRef]; ok {
			key = concrete
		}
	}
	v, ok := c.entries[key]
	return v, ok
}

func (c *CapabilityCache) Set(imageID, imageRef string, v WorkerCapabilities) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]WorkerCapabilities{}
	}
	if c.tags == nil {
		c.tags = map[string]string{}
	}
	key := c.key(imageID, imageRef)
	c.entries[key] = v
	if imageID != "" && imageRef != "" {
		c.tags["ref:"+imageRef] = key
	}
}

// CapabilityProber is implemented by sandbox backends that can probe their
// configured worker image. The runner exposes it as GET /v1/capabilities.
type CapabilityProber interface {
	ProbeCapabilities(ctx context.Context, refresh bool) (WorkerCapabilities, error)
}

func newProbeName() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "artex-cap-" + hex.EncodeToString(b)
}

func capabilityDigest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// probeEnv is the container environment the probe runs with. It mirrors the
// worker container (HOME, no proxy) so env-dependent checks behave the same.
func probeEnv() []string {
	return []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/home/exec", "LANG=C.UTF-8", "TERM=xterm"}
}

// ProbeCapabilities runs the capability probe in a one-shot, no-network,
// read-only container from the backend worker image. Results are cached by image
// digest; refresh forces a new probe.
func (b *DockerBackend) ProbeCapabilities(ctx context.Context, refresh bool) (WorkerCapabilities, error) {
	if b == nil {
		return UnknownCapabilities("docker backend is nil"), fmt.Errorf("docker backend is nil")
	}
	if b.caps == nil {
		b.caps = NewCapabilityCache()
	}
	image := strings.TrimSpace(b.cfg.WorkerImage)
	if image == "" {
		image = DefaultWorkerImage
	}
	// Inspect the image to key the cache by content digest, not by mutable tag.
	var imageID, imageDigest string
	if resp, err := b.dockerDo(ctx, http.MethodGet, "/images/"+url.PathEscape(image)+"/json", nil); err == nil {
		var info struct {
			Id          string   `json:"Id"`
			RepoDigests []string `json:"RepoDigests"`
		}
		if json.NewDecoder(resp.Body).Decode(&info) == nil {
			imageID = info.Id
			if len(info.RepoDigests) > 0 {
				imageDigest = info.RepoDigests[0]
			}
		}
		resp.Body.Close()
	}
	if !refresh {
		if cached, ok := b.caps.Get(imageID, image); ok {
			return cached, nil
		}
	}
	name := newProbeName()
	spec := map[string]any{
		"Image":           image,
		"Cmd":             []string{"sh", "-c", capabilityProbeScript},
		"User":            fmt.Sprintf("%d:%d", WorkerUID, WorkerGID),
		"WorkingDir":      "/workspace",
		"Env":             probeEnv(),
		"NetworkDisabled": true,
		"Labels":          map[string]string{LabelManagedBy: ManagedByRunner, "artex.component": "capability-probe"},
		"HostConfig": map[string]any{
			"ReadonlyRootfs": true,
			"CapDrop":        []string{"ALL"},
			"SecurityOpt":    []string{"no-new-privileges:true"},
			"PidsLimit":      int64(128),
			"Memory":         int64(256 << 20),
			"Tmpfs": map[string]string{
				"/tmp":       "rw,noexec,nosuid,size=32m",
				"/home/exec": "rw,noexec,nosuid,size=32m," + b.tmpfsOwner(ctx),
				"/workspace": "rw,noexec,nosuid,size=32m," + b.tmpfsOwner(ctx),
			},
		},
	}
	id, err := b.createContainer(ctx, name, spec)
	if err != nil {
		caps := UnknownCapabilities("probe container create failed: " + err.Error())
		return caps, nil
	}
	defer func() {
		rctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = b.removeContainer(rctx, id)
	}()
	if err := b.startContainer(ctx, id); err != nil {
		return UnknownCapabilities("probe container start failed: " + err.Error()), nil
	}
	// Wait for the probe to exit (bounded).
	waitCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	waitResp, err := b.dockerDo(waitCtx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/wait?condition=not-running", nil)
	if err != nil {
		return UnknownCapabilities("probe wait failed: " + err.Error()), nil
	}
	var waitOut struct {
		StatusCode int `json:"StatusCode"`
	}
	_ = json.NewDecoder(waitResp.Body).Decode(&waitOut)
	waitResp.Body.Close()
	logsResp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/logs?stdout=true&stderr=true", nil)
	if err != nil {
		return UnknownCapabilities("probe logs failed: " + err.Error()), nil
	}
	defer logsResp.Body.Close()
	stdout, stderr, _, derr := demuxDockerStream(logsResp.Body, 256<<10)
	if derr != nil {
		return UnknownCapabilities("probe logs unreadable: " + derr.Error()), nil
	}
	caps := ParseCapabilityProbe(stdout, stderr)
	caps.ImageID = imageID
	caps.ImageDigest = imageDigest
	if !caps.Known {
		caps.Error = strings.TrimSpace(caps.Error + " (exit " + fmt.Sprint(waitOut.StatusCode) + ")")
		return caps, nil
	}
	// The probe reports the image's ENV merged by Docker only when the image
	// defines it; the runner overrides some at task time. Record what we saw.
	// Do not cache by tag alone when image inspection failed: a mutable tag is
	// not a safe identity for a capability result.
	if imageID != "" || imageDigest != "" {
		b.caps.Set(imageID, image, caps)
	}
	return caps, nil
}

// ProbeCapabilities for the Kubernetes backend creates a one-shot probe pod from
// the same worker image (no network, read-only rootfs, tmpfs workspaces), waits
// for it to finish and reads its log. It is best-effort: any failure returns
// Known=false so the panel filters conservatively.
func (b *KubernetesBackend) ProbeCapabilities(ctx context.Context, refresh bool) (WorkerCapabilities, error) {
	if b == nil || b.kubeClient == nil {
		return UnknownCapabilities("kubernetes backend is nil"), fmt.Errorf("kubernetes backend is nil")
	}
	if b.caps == nil {
		b.caps = NewCapabilityCache()
	}
	image := strings.TrimSpace(b.cfg.WorkerImage)
	if image == "" {
		image = DefaultWorkerImage
	}
	if !refresh {
		if cached, ok := b.caps.Get("", image); ok {
			return cached, nil
		}
	}
	name := newProbeName()
	labels := map[string]string{LabelManagedBy: ManagedByRunner, "artex.component": "capability-probe"}
	pod := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      name,
			"namespace": b.cfg.Namespace,
			"labels":    labels,
		},
		"spec": map[string]any{
			"restartPolicy":                "Never",
			"automountServiceAccountToken": false,
			"containers": []any{map[string]any{
				"name":    "probe",
				"image":   image,
				"command": []string{"sh", "-c", capabilityProbeScript},
				"env": []any{
					map[string]any{"name": "HOME", "value": "/home/exec"},
					map[string]any{"name": "PATH", "value": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
				},
				"securityContext": map[string]any{
					"runAsUser":                int64(10001),
					"runAsGroup":               int64(10001),
					"readOnlyRootFilesystem":   true,
					"allowPrivilegeEscalation": false,
					"capabilities":             map[string]any{"drop": []string{"ALL"}},
				},
				"volumeMounts": []any{
					map[string]any{"name": "tmp", "mountPath": "/tmp"},
					map[string]any{"name": "home", "mountPath": "/home/exec"},
					map[string]any{"name": "workspace", "mountPath": "/workspace"},
				},
			}},
			"volumes": []any{
				map[string]any{"name": "tmp", "emptyDir": map[string]any{"sizeLimit": "32Mi"}},
				map[string]any{"name": "home", "emptyDir": map[string]any{"sizeLimit": "32Mi"}},
				map[string]any{"name": "workspace", "emptyDir": map[string]any{"sizeLimit": "32Mi"}},
			},
		},
	}
	if err := b.create(ctx, "pods", pod, nil); err != nil {
		return UnknownCapabilities("probe pod create failed: " + err.Error()), nil
	}
	defer func() {
		rctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, _ = b.deleteObj(rctx, "pods", name, "")
	}()
	deadline := time.Now().Add(90 * time.Second)
	var lastPod *kubePod
	for {
		if time.Now().After(deadline) {
			return UnknownCapabilities("probe pod did not finish"), nil
		}
		p, err := b.getPod(ctx, name)
		if err == nil {
			lastPod = p
		}
		if err == nil && (p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed") {
			break
		}
		select {
		case <-ctx.Done():
			return UnknownCapabilities("probe cancelled"), nil
		case <-time.After(500 * time.Millisecond):
		}
	}
	logText, err := b.podLog(ctx, name)
	if err != nil {
		return UnknownCapabilities("probe log failed: " + err.Error()), nil
	}
	caps := ParseCapabilityProbe(logText, "")
	if !caps.Known {
		return caps, nil
	}
	// Pull the real image identity from the completed probe pod instead of
	// caching the mutable tag forever. Different tags or repushed tags therefore
	// cannot silently reuse another image's capability set.
	if lastPod != nil && len(lastPod.Status.ContainerStatuses) > 0 {
		cs := lastPod.Status.ContainerStatuses[0]
		caps.ImageID = strings.TrimSpace(cs.ImageID)
		caps.ImageDigest = imageDigestFromRef(cs.Image)
		if caps.ImageDigest == "" {
			caps.ImageDigest = imageDigestFromRef(cs.ImageID)
		}
	}
	if caps.ImageID != "" || caps.ImageDigest != "" {
		b.caps.Set(caps.ImageID, image, caps)
	}
	return caps, nil
}
