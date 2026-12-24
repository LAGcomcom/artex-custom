package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

/* ───────── 依赖清单与探测 ───────── */

const (
	depProbeTTL     = 90 * time.Second
	depJobTimeout   = 20 * time.Minute
	depVersionWait  = 8 * time.Second
	depMaxLogLines  = 400
	depGroupCore    = "core"
	depGroupAgent   = "agent"
	depGroupRuntime = "runtime"
	depGroupSec     = "security"
	depGroupLocal   = "local"
)

// depInfo is one dependency row the UI renders.
type depInfo struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Group    string `json:"group"`
	Purpose  string `json:"purpose"`
	Required bool   `json:"required"`

	Found   bool   `json:"found"`
	Status  string `json:"status"` // ok | missing | outdated | mismatch | partial | unknown
	Version string `json:"version,omitempty"`
	Path    string `json:"path,omitempty"`
	Detail  string `json:"detail,omitempty"`
	MinVer  string `json:"minVersion,omitempty"`

	Manager   string `json:"manager"` // winget | npm | pip | go | bundled | system | manual
	Package   string `json:"package,omitempty"`
	Install   string `json:"installCmd,omitempty"`
	Uninstall string `json:"uninstallCmd,omitempty"`
	Note      string `json:"note,omitempty"`

	Installable bool `json:"installable"`
	Removable   bool `json:"removable"`
	Busy        bool `json:"busy"`
}

type depManagerInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Found   bool   `json:"found"`
	Version string `json:"version,omitempty"`
	Path    string `json:"path,omitempty"`
}

type depSummary struct {
	Total     int `json:"total"`
	OK        int `json:"ok"`
	Missing   int `json:"missing"`
	Attention int `json:"attention"`
	Required  int `json:"required"`
	ReqOK     int `json:"requiredOk"`
}

type depSnapshot struct {
	Items     []depInfo        `json:"items"`
	Managers  []depManagerInfo `json:"managers"`
	Summary   depSummary       `json:"summary"`
	ProbedAt  string           `json:"probedAt"`
	Probing   bool             `json:"probing"`
	ToolDir   string           `json:"toolDir"`
	ToolFiles int              `json:"toolFiles"`
}

type depManager struct {
	cfg  config
	emit func(map[string]any)
	logf func(src, lv, msg string)

	mu       sync.Mutex
	cache    []depInfo
	managers []depManagerInfo
	probedAt time.Time
	probing  bool
	busy     map[string]bool
	cancels  map[string]context.CancelFunc

	toolDir   string
	toolFiles int

	wingetIDs map[string]string // package id -> version（winget list 结果）
}

func newDepManager(cfg config, emit func(map[string]any), logf func(string, string, string)) *depManager {
	return &depManager{
		cfg: cfg, emit: emit, logf: logf,
		busy: map[string]bool{}, cancels: map[string]context.CancelFunc{},
	}
}

func (d *depManager) log(lv, msg string) {
	if d.logf != nil {
		d.logf("deps", lv, msg)
	}
}

func (d *depManager) push(ev map[string]any) {
	if d.emit != nil {
		d.emit(ev)
	}
}

/* ---------- 工具函数 ---------- */

func depHidden(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}

func depFirstLine(s string) string {
	s = strings.TrimSpace(s)
	for i := 0; i < len(s); i++ {
		if s[i] == 13 || s[i] == 10 {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

func depClip(s string, max int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// depVersion runs "<exe> <args>" and returns the first output line.
func depVersion(exe string, args ...string) string {
	if exe == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), depVersionWait)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	depHidden(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	return depClip(depFirstLine(string(out)), 90)
}

// depLook resolves a command on PATH plus a few well-known absolute locations.
func depLook(name string, extra ...string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = "C:\\Windows"
	}
	if p := filepath.Join(sysRoot, "System32", name+".exe"); fileExists(p) {
		return p
	}
	for _, c := range extra {
		if c != "" && fileExists(c) {
			return c
		}
	}
	return ""
}

func depDirSize(root string) int64 {
	var total int64
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			return nil
		}
		total += info.Size()
		return nil
	})
	return total
}

func depMB(n int64) string {
	if n <= 0 {
		return ""
	}
	if n >= 1<<30 {
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	}
	return fmt.Sprintf("%.0f MB", float64(n)/(1<<20))
}

// depVersionAtLeast compares dotted numeric versions (22.20.0 >= 22.19).
func depVersionAtLeast(have, want string) bool {
	clean := func(s string) string {
		s = strings.TrimSpace(s)
		s = strings.TrimPrefix(s, "v")
		s = strings.TrimPrefix(s, "V")
		for i, r := range s {
			if (r < '0' || r > '9') && r != '.' {
				return s[:i]
			}
		}
		return s
	}
	hs := strings.Split(clean(have), ".")
	ws := strings.Split(clean(want), ".")
	n := len(hs)
	if len(ws) > n {
		n = len(ws)
	}
	for i := 0; i < n; i++ {
		var h, w int
		if i < len(hs) {
			h, _ = strconv.Atoi(hs[i])
		}
		if i < len(ws) {
			w, _ = strconv.Atoi(ws[i])
		}
		if h != w {
			return h > w
		}
	}
	return true
}

func depMajor(v string) string {
	v = strings.TrimSpace(v)
	for i, r := range v {
		if r < '0' || r > '9' {
			if i == 0 {
				return ""
			}
			return v[:i]
		}
	}
	return v
}

/* ---------- 包管理器 ---------- */

func (d *depManager) wingetPath() string {
	la := os.Getenv("LOCALAPPDATA")
	return depLook("winget", filepath.Join(la, "Microsoft", "WindowsApps", "winget.exe"))
}

func (d *depManager) npmPath() string {
	if n := findNodeExe(); n != "" {
		dir := filepath.Dir(n)
		for _, c := range []string{filepath.Join(dir, "npm.cmd"), filepath.Join(dir, "npm.exe"), filepath.Join(dir, "npm")} {
			if fileExists(c) {
				return c
			}
		}
	}
	return depLook("npm")
}

func (d *depManager) pyPath() string {
	return depLook("py", filepath.Join(os.Getenv("SystemRoot"), "py.exe"))
}

func (d *depManager) pythonPath() string {
	return depLook("python", filepath.Join(os.Getenv("SystemRoot"), "py.exe"))
}

func (d *depManager) goPath() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return depLook("go", filepath.Join(pf, "Go", "bin", "go.exe"))
}

func (d *depManager) goBinDir() string {
	if home, err := os.UserHomeDir(); err == nil {
		dir := filepath.Join(home, "go", "bin")
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir
		}
	}
	if g := d.goPath(); g != "" {
		if v := depVersion(g, "env", "GOPATH"); v != "" {
			dir := filepath.Join(v, "bin")
			if st, err := os.Stat(dir); err == nil && st.IsDir() {
				return dir
			}
		}
	}
	return ""
}

func (d *depManager) probeManagers() []depManagerInfo {
	out := []depManagerInfo{}
	add := func(id, name, p string, args ...string) {
		m := depManagerInfo{ID: id, Name: name, Path: p, Found: p != ""}
		if p != "" {
			m.Version = depClip(depVersion(p, args...), 40)
		}
		out = append(out, m)
	}
	add("winget", "winget", d.wingetPath(), "--version")
	add("npm", "npm", d.npmPath(), "--version")
	py := d.pyPath()
	if py == "" {
		py = d.pythonPath()
	}
	add("pip", "pip (py -m pip)", py, "-m", "pip", "--version")
	add("go", "go", d.goPath(), "version")
	return out
}

func (d *depManager) managerFound(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, m := range d.managers {
		if m.ID == id {
			return m.Found
		}
	}
	return false
}

// wingetInstalled runs "winget list" once and maps package id -> version, so
// winget-managed tools that expose no command on PATH still count as installed.
func (d *depManager) wingetInstalled() map[string]string {
	out := map[string]string{}
	exe := d.wingetPath()
	if exe == "" {
		return out
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "list", "--accept-source-agreements", "--disable-interactivity")
	depHidden(cmd)
	raw, err := cmd.CombinedOutput()
	if err != nil && len(raw) == 0 {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for i, f := range fields {
			if !strings.Contains(f, ".") || strings.HasPrefix(f, "-") {
				continue
			}
			ver := ""
			if i+1 < len(fields) {
				ver = fields[i+1]
			}
			out[f] = ver
			break
		}
	}
	return out
}

func (d *depManager) wingetHas(pkg string) (string, bool) {
	if pkg == "" || d.wingetIDs == nil {
		return "", false
	}
	if v, ok := d.wingetIDs[pkg]; ok {
		return v, true
	}
	// 大小写不敏感兜底
	for k, v := range d.wingetIDs {
		if strings.EqualFold(k, pkg) {
			return v, true
		}
	}
	return "", false
}

/* ---------- 探测 ---------- */

func (d *depManager) buildSnapshot(items []depInfo, managers []depManagerInfo, probedAt time.Time, toolDir string, toolFiles int, probing bool) depSnapshot {
	d.mu.Lock()
	busy := map[string]bool{}
	for k, v := range d.busy {
		busy[k] = v
	}
	d.mu.Unlock()
	for i := range items {
		if busy[items[i].ID] {
			items[i].Busy = true
		}
	}
	snap := depSnapshot{
		Items: items, Managers: managers, ToolDir: toolDir, ToolFiles: toolFiles, Probing: probing,
	}
	if !probedAt.IsZero() {
		snap.ProbedAt = probedAt.Format(time.RFC3339)
	}
	snap.Summary = depSummarize(items)
	return snap
}

// Snapshot probes synchronously (used by jobs, -deps-dump and screenshots).
func (d *depManager) Snapshot(force bool) depSnapshot {
	d.mu.Lock()
	fresh := !d.probedAt.IsZero() && time.Since(d.probedAt) < depProbeTTL
	cached, managers := d.cache, d.managers
	probedAt, toolDir, toolFiles := d.probedAt, d.toolDir, d.toolFiles
	d.mu.Unlock()

	if force || !fresh || len(cached) == 0 {
		items, mgrs, td, tf := d.probe()
		d.mu.Lock()
		d.cache, d.managers = items, mgrs
		d.toolDir, d.toolFiles = td, tf
		d.probedAt = time.Now()
		cached, managers, toolDir, toolFiles = items, mgrs, td, tf
		probedAt = d.probedAt
		d.mu.Unlock()
	}
	return d.buildSnapshot(cached, managers, probedAt, toolDir, toolFiles, false)
}

// Async returns the cached snapshot immediately and probes in the background,
// pushing a dep_snapshot event when the probe finishes. It never blocks the UI thread.
func (d *depManager) Async(force bool) depSnapshot {
	d.mu.Lock()
	fresh := !d.probedAt.IsZero() && time.Since(d.probedAt) < depProbeTTL
	probing := d.probing
	cached, managers := d.cache, d.managers
	probedAt, toolDir, toolFiles := d.probedAt, d.toolDir, d.toolFiles
	d.mu.Unlock()

	if !probing && (force || !fresh || len(cached) == 0) {
		d.probeAsync()
		probing = true
	}
	return d.buildSnapshot(cached, managers, probedAt, toolDir, toolFiles, probing)
}

func (d *depManager) probeAsync() {
	d.mu.Lock()
	if d.probing {
		d.mu.Unlock()
		return
	}
	d.probing = true
	d.mu.Unlock()

	go func() {
		items, mgrs, td, tf := d.probe()
		d.mu.Lock()
		d.cache, d.managers = items, mgrs
		d.toolDir, d.toolFiles = td, tf
		d.probedAt = time.Now()
		d.probing = false
		probedAt := d.probedAt
		d.mu.Unlock()
		snap := d.buildSnapshot(items, mgrs, probedAt, td, tf, false)
		d.push(map[string]any{"t": "dep_snapshot", "snapshot": snap})
	}()
}
func depSummarize(items []depInfo) depSummary {
	s := depSummary{Total: len(items)}
	for _, it := range items {
		switch it.Status {
		case "ok":
			s.OK++
		case "missing":
			s.Missing++
		default:
			s.Attention++
		}
		if it.Required {
			s.Required++
			if it.Status == "ok" {
				s.ReqOK++
			}
		}
	}
	return s
}

// depSpec is the static description of one dependency.
type depSpec struct {
	id       string
	name     string
	group    string
	purpose  string
	required bool
	minVer   string
	manager  string
	pkg      string
	module   string // go install module path
	note     string
}

func depSpecs() []depSpec {
	return []depSpec{
		/* ── 核心 ── */
		{id: "artex", name: "ARTX 后端", group: depGroupCore, purpose: "artex.exe 主程序（面板 + 任务引擎）", required: true, manager: "bundled"},
		{id: "webview2", name: "WebView2 运行时", group: depGroupCore, purpose: "启动器界面渲染（Chromium 内核）", required: true, manager: "winget", pkg: "Microsoft.EdgeWebView2Runtime"},
		{id: "postgresql", name: "PostgreSQL 服务端", group: depGroupCore, purpose: "任务/漏洞/流量数据库", required: true, manager: "winget", pkg: "PostgreSQL.PostgreSQL.18", note: "服务端大版本必须与数据目录 PG_VERSION 一致"},
		{id: "pgdata", name: "PostgreSQL 数据目录", group: depGroupCore, purpose: "pgdata 集群（任务与漏洞数据）", required: true, manager: "bundled"},
		{id: "agent-token", name: "Agent 令牌", group: depGroupCore, purpose: "agent.token（/api/agent 鉴权）", required: true, manager: "bundled", note: "首次启动 ARTX 时自动生成"},

		/* ── Agent ── */
		{id: "node", name: "Node.js", group: depGroupAgent, purpose: "内置 Agent 运行时（PI CLI）", required: true, minVer: "22.19", manager: "winget", pkg: "OpenJS.NodeJS.LTS"},
		{id: "agent-runtime", name: "Agent 运行时目录", group: depGroupAgent, purpose: "launcher-agent（PI CLI + 扩展 + 提示词）", required: true, manager: "bundled"},
		{id: "llm-gateway", name: "LLM 网关", group: depGroupAgent, purpose: "Agent 与任务推理通道", required: true, manager: "manual", note: "由本机网关进程提供，探测端口监听状态"},

		/* ── 任务运行时工具 ── */
		{id: "python", name: "Python 3", group: depGroupRuntime, purpose: "任务脚本 / 工具链运行时", manager: "winget", pkg: "Python.Python.3.12"},
		{id: "pip", name: "pip", group: depGroupRuntime, purpose: "Python 包安装（sqlmap / bbot / semgrep）", manager: "manual", note: "随 Python 安装；缺失时执行 py -m ensurepip"},
		{id: "git", name: "Git", group: depGroupRuntime, purpose: "仓库拉取 / 补丁对比", manager: "winget", pkg: "Git.Git"},
		{id: "go", name: "Go", group: depGroupRuntime, purpose: "编译安装 nuclei / ffuf 等 Go 工具", manager: "winget", pkg: "GoLang.Go"},
		{id: "java", name: "Java (JDK 21)", group: depGroupRuntime, purpose: "Ghidra 等 JVM 工具依赖", manager: "winget", pkg: "Microsoft.OpenJDK.21"},
		{id: "7zip", name: "7-Zip", group: depGroupRuntime, purpose: "压缩包解压（工具/样本）", manager: "winget", pkg: "7zip.7zip"},
		{id: "jq", name: "jq", group: depGroupRuntime, purpose: "JSON 处理（API 响应分析）", manager: "winget", pkg: "jqlang.jq"},
		{id: "curl", name: "curl", group: depGroupRuntime, purpose: "HTTP 请求", manager: "system", note: "Windows 自带"},
		{id: "tar", name: "tar", group: depGroupRuntime, purpose: "归档打包", manager: "system", note: "Windows 自带"},
		{id: "ssh", name: "OpenSSH 客户端", group: depGroupRuntime, purpose: "远程主机操作", manager: "system", note: "Windows 可选功能"},
		{id: "powershell", name: "Windows PowerShell", group: depGroupRuntime, purpose: "任务脚本执行", manager: "system", note: "系统自带"},
		{id: "certutil", name: "certutil", group: depGroupRuntime, purpose: "证书/编码工具", manager: "system", note: "系统自带"},

		/* ── 安全工具 ── */
		{id: "nmap", name: "Nmap", group: depGroupSec, purpose: "端口与服务扫描", manager: "winget", pkg: "Insecure.Nmap"},
		{id: "nuclei", name: "nuclei", group: depGroupSec, purpose: "模板化漏洞扫描", manager: "go", module: "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"},
		{id: "subfinder", name: "subfinder", group: depGroupSec, purpose: "子域名枚举", manager: "go", module: "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"},
		{id: "httpx", name: "httpx", group: depGroupSec, purpose: "存活探测与指纹", manager: "go", module: "github.com/projectdiscovery/httpx/cmd/httpx@latest"},
		{id: "katana", name: "katana", group: depGroupSec, purpose: "爬虫与端点发现", manager: "go", module: "github.com/projectdiscovery/katana/cmd/katana@latest"},
		{id: "ffuf", name: "ffuf", group: depGroupSec, purpose: "目录/参数模糊测试", manager: "go", module: "github.com/ffuf/ffuf/v2@latest"},
		{id: "gobuster", name: "gobuster", group: depGroupSec, purpose: "目录/DNS 爆破", manager: "go", module: "github.com/OJ/gobuster/v3@latest"},
		{id: "sqlmap", name: "sqlmap", group: depGroupSec, purpose: "SQL 注入自动化", manager: "pip", pkg: "sqlmap"},
		{id: "bbot", name: "bbot", group: depGroupSec, purpose: "自动化侦察编排", manager: "pip", pkg: "bbot"},
		{id: "semgrep", name: "semgrep", group: depGroupSec, purpose: "源码静态分析", manager: "pip", pkg: "semgrep"},
		{id: "playwright", name: "Playwright", group: depGroupSec, purpose: "浏览器自动化（动态验证）", manager: "npm", pkg: "playwright", note: "安装后需执行 npx playwright install chromium"},

		/* ── 本地工具目录 ── */
		{id: "tool-dir", name: "本地工具目录", group: depGroupLocal, purpose: "data\tools\bin（任务优先调用的工具）", manager: "bundled", note: "把免安装工具丢进该目录即可被任务识别"},
	}
}

func (d *depManager) probe() ([]depInfo, []depManagerInfo, string, int) {
	managers := d.probeManagers()
	d.mu.Lock()
	d.managers = managers
	d.mu.Unlock()
	d.wingetIDs = d.wingetInstalled()
	specs := depSpecs()
	toolDir := filepath.Join(d.cfg.Home, "data", "tools", "bin")
	toolFiles := 0
	if ents, err := os.ReadDir(toolDir); err == nil {
		for _, e := range ents {
			if !e.IsDir() {
				toolFiles++
			}
		}
	}
	goBin := d.goBinDir()

	// 逐项探测并发执行（版本探测要拉起子进程，串行会拖到几十秒）
	results := make([]depInfo, len(specs))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for idx := range specs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = d.probeOne(specs[idx], goBin, toolDir, toolFiles)
		}(idx)
	}
	wg.Wait()
	return results, managers, toolDir, toolFiles
}

func (d *depManager) probeOne(s depSpec, goBin, toolDir string, toolFiles int) depInfo {
	it := depInfo{
		ID: s.id, Name: s.name, Group: s.group, Purpose: s.purpose,
		Required: s.required, MinVer: s.minVer, Manager: s.manager,
		Package: s.pkg, Note: s.note, Status: "unknown",
	}
	switch s.id {
	case "artex":
		it.Path = d.cfg.ArtexExe
		if st, err := os.Stat(d.cfg.ArtexExe); err == nil {
			it.Found = true
			it.Status = "ok"
			it.Detail = depMB(st.Size()) + " · " + st.ModTime().Format("2006-01-02 15:04")
		} else {
			it.Status = "missing"
		}
	case "webview2":
		it.Found, it.Version, it.Path = probeWebView2()
		if it.Found {
			it.Status = "ok"
		} else {
			it.Status = "missing"
		}
	case "postgresql":
		bin := d.cfg.PgBin
		ctl := filepath.Join(bin, "pg_ctl.exe")
		it.Path = bin
		if fileExists(ctl) {
			it.Found = true
			it.Version = depVersion(filepath.Join(bin, "postgres.exe"), "--version")
			it.Status = "ok"
			dataVer := ""
			if b, err := os.ReadFile(filepath.Join(d.cfg.PgData, "PG_VERSION")); err == nil {
				dataVer = strings.TrimSpace(string(b))
			}
			if dataVer != "" {
				it.Detail = "数据目录 PG_VERSION=" + dataVer
				if mv := depMajor(it.Version); mv != "" && mv != dataVer {
					it.Status = "mismatch"
					it.Detail += "（与服务端 " + mv + " 不一致，无法启动）"
				}
			}
		} else {
			it.Status = "missing"
		}
	case "pgdata":
		it.Path = d.cfg.PgData
		if st, err := os.Stat(d.cfg.PgData); err == nil && st.IsDir() {
			it.Found = true
			it.Status = "ok"
			if b, err := os.ReadFile(filepath.Join(d.cfg.PgData, "PG_VERSION")); err == nil {
				it.Version = "PG " + strings.TrimSpace(string(b))
			}
			it.Detail = depMB(depDirSize(d.cfg.PgData))
		} else {
			it.Status = "missing"
		}
	case "agent-token":
		p := filepath.Join(d.cfg.Home, "agent.token")
		if !fileExists(p) {
			p = filepath.Join(d.cfg.Home, "keys", "agent.token")
		}
		it.Path = p
		if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) >= 32 {
			it.Found = true
			it.Status = "ok"
			it.Detail = strconv.Itoa(len(strings.TrimSpace(string(b)))) + " 字节"
		} else {
			it.Status = "missing"
		}
	case "node":
		p := findNodeExe()
		it.Path = p
		if p != "" {
			it.Found = true
			it.Version = depVersion(p, "--version")
			it.Status = "ok"
			if it.MinVer != "" && !depVersionAtLeast(it.Version, it.MinVer) {
				it.Status = "outdated"
				it.Detail = "需要 >= " + it.MinVer
			}
		} else {
			it.Status = "missing"
		}
	case "agent-runtime":
		root := findAgentRoot()
		it.Path = root
		if root == "" {
			it.Status = "missing"
			break
		}
		missing := []string{}
		for _, rel := range []string{
			filepath.Join("node_modules", "@earendil-works", "pi-coding-agent", "dist", "bundle", "cli.js"),
			filepath.Join("extension", "artx-operator.mjs"),
			filepath.Join("prompts", "artx-operator.md"),
		} {
			if !fileExists(filepath.Join(root, rel)) {
				missing = append(missing, filepath.Base(rel))
			}
		}
		if len(missing) > 0 {
			it.Found = true
			it.Status = "partial"
			it.Detail = "缺少：" + strings.Join(missing, "、")
		} else {
			it.Found = true
			it.Status = "ok"
			it.Detail = depMB(depDirSize(root))
		}
	case "llm-gateway":
		it.Path = d.cfg.LlmEndpoint
		it.Found = portOpen(portOf(d.cfg.LlmEndpoint))
		if it.Found {
			it.Status = "ok"
			it.Detail = "监听中"
		} else {
			it.Status = "missing"
			it.Detail = "未监听"
		}
	case "pip":
		py := d.pyPath()
		if py == "" {
			py = d.pythonPath()
		}
		it.Path = py
		if py != "" {
			it.Found = true
			it.Version = depVersion(py, "-m", "pip", "--version")
			if it.Version == "" {
				it.Status = "missing"
				it.Detail = "pip 不可用（py -m ensurepip）"
			} else {
				it.Status = "ok"
			}
		} else {
			it.Status = "missing"
		}
	case "tool-dir":
		it.Path = toolDir
		if st, err := os.Stat(toolDir); err == nil && st.IsDir() {
			it.Found = true
			it.Status = "ok"
			it.Version = strconv.Itoa(toolFiles) + " 个文件"
		} else {
			it.Status = "missing"
			it.Detail = "目录不存在（可一键创建）"
		}
	default:
		p := d.lookupTool(s.id, goBin)
		it.Path = p
		if p == "" && s.manager == "winget" {
			if ver, ok := d.wingetHas(s.pkg); ok {
				it.Found = true
				it.Status = "ok"
				it.Version = ver
				it.Detail = "由 winget 管理（命令未在 PATH 暴露）"
				it.Path = "winget:" + s.pkg
				d.decorate(&it, s)
				return it
			}
		}
		if p == "" {
			it.Status = "missing"
		} else {
			it.Found = true
			it.Version = d.toolVersion(s.id, p)
			it.Status = "ok"
			if it.MinVer != "" && it.Version != "" && !depVersionAtLeast(it.Version, it.MinVer) {
				it.Status = "outdated"
				it.Detail = "需要 >= " + it.MinVer
			}
		}
	}
	d.decorate(&it, s)
	return it
}

// lookupTool resolves a host tool, including go-installed binaries.
func (d *depManager) lookupTool(id, goBin string) string {
	names := map[string][]string{
		"python": {"python", "py"}, "git": {"git"}, "go": {"go"}, "java": {"java"},
		"7zip": {"7z", "7za"}, "jq": {"jq"}, "curl": {"curl"}, "tar": {"tar"},
		"ssh": {"ssh"}, "powershell": {"powershell"}, "certutil": {"certutil"},
		"nmap": {"nmap"}, "nuclei": {"nuclei"}, "subfinder": {"subfinder"},
		"httpx": {"httpx"}, "katana": {"katana"}, "ffuf": {"ffuf"},
		"gobuster": {"gobuster"}, "sqlmap": {"sqlmap", "sqlmap.py"}, "bbot": {"bbot"},
		"semgrep": {"semgrep"}, "playwright": {"playwright"},
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = "C:\\Windows"
	}
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = "C:\\Program Files"
	}
	appData := os.Getenv("APPDATA")
	extra := map[string][]string{
		"python":     {filepath.Join(sysRoot, "py.exe")},
		"7zip":       {filepath.Join(pf, "7-Zip", "7z.exe")},
		"go":         {filepath.Join(pf, "Go", "bin", "go.exe")},
		"git":        {filepath.Join(pf, "Git", "cmd", "git.exe")},
		"playwright": {filepath.Join(appData, "npm", "playwright.cmd")},
		"powershell": {filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")},
		"ssh":        {filepath.Join(sysRoot, "System32", "OpenSSH", "ssh.exe")},
		"curl":       {filepath.Join(sysRoot, "System32", "curl.exe")},
		"tar":        {filepath.Join(sysRoot, "System32", "tar.exe")},
		"certutil":   {filepath.Join(sysRoot, "System32", "certutil.exe")},
	}
	for _, n := range names[id] {
		if p := depLook(n, extra[id]...); p != "" {
			return p
		}
	}
	if goBin != "" {
		for _, n := range names[id] {
			for _, ext := range []string{".exe", ".cmd", ""} {
				if p := filepath.Join(goBin, n+ext); fileExists(p) {
					return p
				}
			}
		}
	}
	return ""
}

func (d *depManager) toolVersion(id, p string) string {
	switch id {
	case "python":
		return depVersion(p, "--version")
	case "go":
		return depVersion(p, "version")
	case "java":
		return depVersion(p, "-version")
	case "powershell":
		return ""
	case "certutil":
		return ""
	case "sqlmap":
		return depVersion(p, "--version")
	case "playwright":
		return depVersion(p, "--version")
	case "7zip":
		return ""
	default:
		return depVersion(p, "--version")
	}
}


const depHKLM = 0x80000002

// regQueryString reads a string value from HKLM, reusing the launcher's registry procs.
func regQueryString(key, value string) string {
	sub, err := syscall.UTF16PtrFromString(key)
	if err != nil {
		return ""
	}
	var h uintptr
	if r, _, _ := pRegOpenKeyExW.Call(depHKLM, uintptr(unsafe.Pointer(sub)), 0, keyQueryValue, uintptr(unsafe.Pointer(&h))); r != 0 {
		return ""
	}
	defer pRegCloseKey.Call(h)
	name, err := syscall.UTF16PtrFromString(value)
	if err != nil {
		return ""
	}
	var typ uint32
	var size uint32 = 512
	buf := make([]uint16, 256)
	r, _, _ := pRegQueryValueExW.Call(h, uintptr(unsafe.Pointer(name)), 0, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r != 0 {
		return ""
	}
	return strings.TrimRight(syscall.UTF16ToString(buf), string(rune(0)))
}

// probeWebView2 reports the installed WebView2 runtime version and location.
func probeWebView2() (bool, string, string) {
	keys := []string{
		`HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`,
		`HKLM\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`,
	}
	for _, k := range keys {
		if v := regQueryString(k, "pv"); v != "" {
			return true, v, k
		}
	}
	pf86 := os.Getenv("ProgramFiles(x86)")
	if pf86 == "" {
		pf86 = "C:\\Program Files (x86)"
	}
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = "C:\\Program Files"
	}
	for _, base := range []string{
		filepath.Join(pf86, "Microsoft", "EdgeWebView", "Application"),
		filepath.Join(pf, "Microsoft", "EdgeWebView", "Application"),
	} {
		if st, err := os.Stat(base); err == nil && st.IsDir() {
			ver := ""
			if ents, err := os.ReadDir(base); err == nil {
				for _, e := range ents {
					if e.IsDir() && len(e.Name()) > 0 && e.Name()[0] >= '0' && e.Name()[0] <= '9' {
						ver = e.Name()
					}
				}
			}
			return true, ver, base
		}
	}
	return false, "", ""
}

func portOf(endpoint string) int {
	ep := strings.TrimSpace(endpoint)
	if i := strings.LastIndex(ep, ":"); i >= 0 {
		if n, err := strconv.Atoi(ep[i+1:]); err == nil {
			return n
		}
	}
	return 0
}

/* ---------- 安装 / 卸载命令 ---------- */

func (d *depManager) decorate(it *depInfo, s depSpec) {
	switch it.Manager {
	case "winget":
		if !d.managerFound("winget") {
			it.Note = joinNote(it.Note, "未检测到 winget，无法自动安装")
			break
		}
		it.Installable = true
		it.Removable = true
		it.Install = "winget install --id " + s.pkg + " -e --accept-source-agreements --accept-package-agreements"
		it.Uninstall = "winget uninstall --id " + s.pkg + " -e"
	case "npm":
		if !d.managerFound("npm") {
			it.Note = joinNote(it.Note, "未检测到 npm（需要 Node.js）")
			break
		}
		it.Installable = true
		it.Removable = true
		it.Install = "npm install -g " + s.pkg
		it.Uninstall = "npm uninstall -g " + s.pkg
	case "pip":
		if !d.managerFound("pip") {
			it.Note = joinNote(it.Note, "未检测到 pip（需要 Python）")
			break
		}
		it.Installable = true
		it.Removable = true
		it.Install = "py -m pip install " + s.pkg
		it.Uninstall = "py -m pip uninstall -y " + s.pkg
	case "go":
		if !d.managerFound("go") {
			it.Note = joinNote(it.Note, "未检测到 Go 工具链，无法 go install")
			break
		}
		it.Installable = true
		it.Removable = true
		it.Install = "go install " + s.module
		it.Uninstall = "删除 " + filepath.Join("%USERPROFILE%", "go", "bin", s.id+".exe")
	case "bundled":
		if it.ID == "tool-dir" {
			it.Installable = true
			it.Install = "创建目录 " + it.Path
			it.Note = joinNote(it.Note, "仅创建空目录，不改动已有文件")
		}
	case "system":
		it.Note = joinNote(it.Note, "系统组件，不提供自动安装/卸载")
	case "manual":
		it.Note = joinNote(it.Note, "需要手动处理")
	}
	if it.Required && it.Removable {
		it.Note = joinNote(it.Note, "必需依赖：卸载会影响启动")
	}
}

func joinNote(a, b string) string {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	switch {
	case a == "":
		return b
	case b == "":
		return a
	default:
		return a + "；" + b
	}
}

/* ---------- 任务执行 ---------- */

type depJob struct {
	id     string
	action string // install | uninstall
	cmd    *exec.Cmd
	remove string // file to delete (go uninstall)
	label  string
}

func (d *depManager) Start(id, action string) error {
	id = strings.TrimSpace(id)
	action = strings.ToLower(strings.TrimSpace(action))
	if action != "install" && action != "uninstall" {
		return fmt.Errorf("未知操作：%s", action)
	}
	snap := d.Snapshot(false)
	var item *depInfo
	for i := range snap.Items {
		if snap.Items[i].ID == id {
			item = &snap.Items[i]
			break
		}
	}
	if item == nil {
		return fmt.Errorf("未知依赖：%s", id)
	}
	if action == "install" && !item.Installable {
		return fmt.Errorf("%s 不支持自动安装（%s）", item.Name, item.Note)
	}
	if action == "uninstall" && !item.Removable {
		return fmt.Errorf("%s 不支持自动卸载（%s）", item.Name, item.Note)
	}

	d.mu.Lock()
	if d.busy[id] {
		d.mu.Unlock()
		return fmt.Errorf("%s 正在执行其他操作", item.Name)
	}
	d.busy[id] = true
	d.mu.Unlock()

	job, err := d.buildJob(*item, action)
	if err != nil {
		d.mu.Lock()
		delete(d.busy, id)
		d.mu.Unlock()
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), depJobTimeout)
	d.mu.Lock()
	d.cancels[id] = cancel
	d.mu.Unlock()

	go d.runJob(ctx, cancel, job)
	return nil
}

func (d *depManager) buildJob(item depInfo, action string) (depJob, error) {
	job := depJob{id: item.ID, action: action, label: item.Name}
	var exe string
	var args []string

	switch item.Manager {
	case "winget":
		exe = d.wingetPath()
		if exe == "" {
			return job, fmt.Errorf("未找到 winget")
		}
		if action == "install" {
			args = []string{"install", "--id", item.Package, "-e", "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity"}
		} else {
			args = []string{"uninstall", "--id", item.Package, "-e", "--disable-interactivity"}
		}
	case "npm":
		exe = d.npmPath()
		if exe == "" {
			return job, fmt.Errorf("未找到 npm")
		}
		if action == "install" {
			args = []string{"install", "-g", item.Package}
		} else {
			args = []string{"uninstall", "-g", item.Package}
		}
	case "pip":
		exe = d.pyPath()
		if exe == "" {
			exe = d.pythonPath()
		}
		if exe == "" {
			return job, fmt.Errorf("未找到 Python")
		}
		if action == "install" {
			args = []string{"-m", "pip", "install", "--disable-pip-version-check", item.Package}
		} else {
			args = []string{"-m", "pip", "uninstall", "-y", item.Package}
		}
	case "go":
		if action == "install" {
			exe = d.goPath()
			if exe == "" {
				return job, fmt.Errorf("未找到 go")
			}
			var spec depSpec
			for _, s := range depSpecs() {
				if s.id == item.ID {
					spec = s
				}
			}
			args = []string{"install", spec.module}
		} else {
			// go install 没有卸载命令：删除 GOPATH/bin 下的可执行文件。
			target := item.Path
			if target == "" {
				if dir := d.goBinDir(); dir != "" {
					target = filepath.Join(dir, item.ID+".exe")
				}
			}
			if target == "" || !fileExists(target) {
				return job, fmt.Errorf("找不到可删除的可执行文件")
			}
			if !strings.Contains(strings.ToLower(target), strings.ToLower("go")) {
				return job, errors.New("拒绝删除非 go 目录下的文件：" + target)
			}
			job.remove = target
			return job, nil
		}
	case "bundled":
		if item.ID == "tool-dir" && action == "install" {
			job.remove = ""
			job.label = item.Name
			return job, nil
		}
		return job, fmt.Errorf("%s 不支持该操作", item.Name)
	default:
		return job, fmt.Errorf("%s 不支持自动操作", item.Name)
	}

	job.cmd = exec.Command(exe, args...)
	depHidden(job.cmd)
	job.cmd.Env = append(os.Environ(), "NO_COLOR=1")
	return job, nil
}

func (d *depManager) runJob(ctx context.Context, cancel context.CancelFunc, job depJob) {
	defer func() {
		cancel()
		d.mu.Lock()
		delete(d.busy, job.id)
		delete(d.cancels, job.id)
		d.mu.Unlock()
	}()

	actionText := "安装"
	if job.action == "uninstall" {
		actionText = "卸载"
	}
	d.push(map[string]any{"t": "dep_job", "id": job.id, "action": job.action, "phase": "start", "text": actionText + " " + job.label})
	d.log("info", actionText+"开始："+job.label)

	emitLine := func(line string) {
		line = strings.TrimRight(line, string(rune(13)))
		if strings.TrimSpace(line) == "" {
			return
		}
		d.push(map[string]any{"t": "dep_job", "id": job.id, "action": job.action, "phase": "log", "text": depClip(line, 400)})
	}

	var runErr error
	switch {
	case job.cmd == nil && job.remove == "" && job.id == "tool-dir":
		dir := filepath.Join(d.cfg.Home, "data", "tools", "bin")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			runErr = err
		} else {
			emitLine("已创建目录 " + dir)
		}
	case job.cmd == nil && job.remove != "":
		if err := os.Remove(job.remove); err != nil {
			runErr = err
		} else {
			emitLine("已删除 " + job.remove)
		}
	default:
		stdout, err := job.cmd.StdoutPipe()
		if err != nil {
			runErr = err
			break
		}
		stderr, err := job.cmd.StderrPipe()
		if err != nil {
			runErr = err
			break
		}
		if err := job.cmd.Start(); err != nil {
			runErr = err
			break
		}
		var wg sync.WaitGroup
		wg.Add(2)
		pump := func(r io.Reader) {
			defer wg.Done()
			sc := bufio.NewScanner(r)
			sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
			n := 0
			for sc.Scan() {
				if n < depMaxLogLines {
					emitLine(sc.Text())
				}
				n++
			}
		}
		go pump(stdout)
		go pump(stderr)
		done := make(chan error, 1)
		go func() { done <- job.cmd.Wait() }()
		select {
		case runErr = <-done:
		case <-ctx.Done():
			if job.cmd.Process != nil {
				_ = job.cmd.Process.Kill()
			}
			runErr = errors.New("已取消")
		}
		wg.Wait()
	}

	// 重新探测，让 UI 立刻看到新状态。
	snap := d.Snapshot(true)
	var updated *depInfo
	for i := range snap.Items {
		if snap.Items[i].ID == job.id {
			updated = &snap.Items[i]
			break
		}
	}

	ev := map[string]any{"t": "dep_job", "id": job.id, "action": job.action, "phase": "done", "snapshot": snap}
	if runErr != nil {
		ev["phase"] = "error"
		ev["text"] = actionText + "失败：" + runErr.Error()
		d.log("err", actionText+"失败："+job.label+" · "+runErr.Error())
	} else {
		ev["text"] = actionText + "完成：" + job.label
		d.log("ok", actionText+"完成："+job.label)
	}
	if updated != nil {
		ev["status"] = updated.Status
		ev["version"] = updated.Version
	}
	d.push(ev)
}

func (d *depManager) Cancel(id string) error {
	d.mu.Lock()
	cancel := d.cancels[id]
	d.mu.Unlock()
	if cancel == nil {
		return fmt.Errorf("没有正在执行的任务：%s", id)
	}
	cancel()
	return nil
}

func (d *depManager) Busy(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.busy[id]
}

// depExportJSON is a small helper for -deps-dump (debugging / scripting).
func (d *depManager) depExportJSON() string {
	b, _ := json.MarshalIndent(d.Snapshot(true), "", "  ")
	return string(b)
}

func depSortedIDs(items []depInfo) []string {
	ids := make([]string, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	sort.Strings(ids)
	return ids
}
