package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

type config struct {
	Home        string
	ArtexExe    string
	PgBin       string
	PgData      string
	PgPort      int
	PanelPort   int
	ProxyPort   int
	LlmEndpoint string
	Args        []string
	Env         []string
	LogDir      string
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func findPgBin(def string) string {
	cands := []string{}
	if v := strings.TrimSpace(os.Getenv("ARTX_PG_BIN")); v != "" {
		cands = append(cands, v)
	}
	cands = append(cands, def, "D:\\sqlp\\bin")
	for _, base := range []string{"C:\\Program Files\\PostgreSQL", "D:\\PostgreSQL", "D:\\pgsql", "D:\\sqlp"} {
		ents, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		var names []string
		for _, e := range ents {
			if e.IsDir() {
				names = append(names, e.Name())
			}
		}
		sort.Sort(sort.Reverse(sort.StringSlice(names)))
		for _, n := range names {
			cands = append(cands, filepath.Join(base, n, "bin"))
		}
	}
	for _, c := range cands {
		if fileExists(filepath.Join(c, "pg_ctl.exe")) {
			return c
		}
	}
	return def
}

func defaultConfig() config {
	home := os.Getenv("ARTX_HOME")
	if home == "" {
		if exe, err := os.Executable(); err == nil {
			d := filepath.Dir(exe)
			if fileExists(filepath.Join(d, "artex.exe")) {
				home = d
			}
		}
	}
	if home == "" {
		home = "D:\\ARTEX"
	}
	c := config{
		Home:        home,
		PgData:      filepath.Join(home, "pgdata"),
		PgPort:      55432,
		PanelPort:   8787,
		ProxyPort:   8788,
		LlmEndpoint: "127.0.0.1:3425",
		Args:        []string{"-dev-insecure-no-isolation"},
		Env: []string{
			"ARTEX_SANDBOX=off",
			"ARTEX_ALLOW_UNISOLATED=1",
			"ARTEX_LLM_PRIVATE_ENDPOINTS=127.0.0.1:8326,127.0.0.1:3425",
		},
	}
	c.ArtexExe = filepath.Join(home, "artex.exe")
	c.LogDir = filepath.Join(home, "logs")
	c.PgBin = findPgBin("C:\\Program Files\\PostgreSQL\\17\\bin")
	return c
}

type svcState struct{ S, V string }

type modelSnap struct {
	State    string
	Index    int
	Step     string
	Detail   string
	Progress float64
	Reason   string
	Version  string
	Svc      map[string]svcState
}

type model struct {
	mu       sync.Mutex
	state    string
	index    int
	step     string
	detail   string
	progress float64
	reason   string
	version  string
	svc      map[string]svcState
}

func newModel() *model {
	return &model{
		state:   "idle",
		version: "v0.7.2-custom",
		svc: map[string]svcState{
			"pg":    {"off", "未启动"},
			"panel": {"off", "未运行"},
			"proxy": {"off", "—"},
			"llm":   {"off", "—"},
			"time":  {"", "—"},
			"ver":   {"", "v0.7.2-custom"},
		},
	}
}

func (m *model) set(state string, index int, step, detail string, progress float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state, m.index, m.step, m.detail, m.progress = state, index, step, detail, progress
}

func (m *model) setSvc(k, s, v string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.svc[k] = svcState{s, v}
}

func (m *model) setReason(r string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reason = r
}

func (m *model) setVersion(v string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.version = v
	m.svc["ver"] = svcState{"", v}
}

func (m *model) snap() modelSnap {
	m.mu.Lock()
	defer m.mu.Unlock()
	svc := make(map[string]svcState, len(m.svc))
	for k, v := range m.svc {
		svc[k] = v
	}
	return modelSnap{
		State: m.state, Index: m.index, Step: m.step, Detail: m.detail,
		Progress: m.progress, Reason: m.reason, Version: m.version, Svc: svc,
	}
}

type logLine struct {
	TS  time.Time
	Src string
	LV  string
	Msg string
}

type logStore struct {
	mu    sync.Mutex
	lines []logLine
}

const maxLogLines = 4000

func (l *logStore) add(src, lv, msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, logLine{time.Now(), src, lv, msg})
	if len(l.lines) > maxLogLines {
		l.lines = l.lines[len(l.lines)-maxLogLines:]
	}
}

func (l *logStore) snapshot() []logLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]logLine, len(l.lines))
	copy(out, l.lines)
	return out
}

func (l *logStore) clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = nil
}

type prefs struct {
	Theme      string
	Mode       string
	Motion     bool
	AutoStart  bool
	AutoOpen   bool
	AgentWatch bool
}

type prefsFile struct {
	Theme      string "json:\"theme\""
	Mode       string "json:\"mode\""
	Motion     bool   "json:\"motion\""
	AutoStart  bool   "json:\"autostart\""
	AutoOpen   bool   "json:\"autoOpen\""
	AgentWatch *bool  "json:\"agentWatch\""
}

func prefsPath() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = os.TempDir()
	}
	return filepath.Join(d, "ARTX-Launcher", "prefs.json")
}

func loadPrefs() prefs {
	p := prefs{Theme: "violet", Mode: "dark", Motion: true, AgentWatch: true}
	if b, err := os.ReadFile(prefsPath()); err == nil {
		var f prefsFile
		if json.Unmarshal(b, &f) == nil {
			if f.Theme == "violet" || f.Theme == "crimson" {
				p.Theme = f.Theme
			}
			if f.Mode == "light" || f.Mode == "dark" {
				p.Mode = f.Mode
			}
			p.Motion = f.Motion
			p.AutoOpen = f.AutoOpen
			if f.AgentWatch != nil {
				p.AgentWatch = *f.AgentWatch
			}
		}
	}
	return p
}

func savePrefs(p prefs) {
	path := prefsPath()
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	f := prefsFile{Theme: p.Theme, Mode: p.Mode, Motion: p.Motion, AutoStart: p.AutoStart, AutoOpen: p.AutoOpen, AgentWatch: &p.AgentWatch}
	if b, err := json.MarshalIndent(f, "", "  "); err == nil {
		_ = os.WriteFile(path, b, 0o644)
	}
}

func appendLauncherLog(cfg config, msg string) {
	if cfg.LogDir == "" {
		return
	}
	_ = os.MkdirAll(cfg.LogDir, 0o755)
	f, err := os.OpenFile(filepath.Join(cfg.LogDir, "launcher.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006/01/02 15:04:05"), msg)
}

type engine struct {
	cfg    config
	m      *model
	logs   *logStore
	notify func()

	mu        sync.Mutex
	busy      bool
	startedPG bool
	startedAt time.Time
}

func newEngine(cfg config, m *model, logs *logStore, notify func()) *engine {
	if notify == nil {
		notify = func() {}
	}
	return &engine{cfg: cfg, m: m, logs: logs, notify: notify}
}

func (e *engine) log(src, lv, msg string) {
	e.logs.add(src, lv, msg)
	if src == "launcher" {
		appendLauncherLog(e.cfg, msg)
	}
	e.notify()
}

func portOpen(port int) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 400*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func (e *engine) llmOK() bool {
	c, err := net.DialTimeout("tcp", e.cfg.LlmEndpoint, 400*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func (e *engine) pgReady() bool {
	cmd := exec.Command(filepath.Join(e.cfg.PgBin, "pg_isready.exe"), "-h", "127.0.0.1", "-p", fmt.Sprint(e.cfg.PgPort))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run() == nil
}

func (e *engine) startPG() error {
	e.m.setSvc("pg", "busy", fmt.Sprintf("启动中 · %d", e.cfg.PgPort))
	args := []string{"-D", e.cfg.PgData, "-l", filepath.Join(e.cfg.LogDir, "pg.out.log"), "-o", fmt.Sprintf("-p %d", e.cfg.PgPort), "start"}
	e.log("pg", "info", "pg_ctl "+strings.Join(args, " "))
	_ = os.MkdirAll(e.cfg.LogDir, 0o755)
	outPath := filepath.Join(e.cfg.LogDir, "pgctl.out.log")
	outF, ferr := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	cmd := exec.Command(filepath.Join(e.cfg.PgBin, "pg_ctl.exe"), args...)
	cmd.Dir = e.cfg.Home
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if ferr == nil {
		cmd.Stdout = outF
		cmd.Stderr = outF
	}
	runErr := cmd.Run()
	if outF != nil {
		outF.Close()
	}
	if runErr != nil {
		msg := ""
		if ferr == nil {
			if b, rerr := os.ReadFile(outPath); rerr == nil {
				msg = strings.TrimSpace(string(b))
			}
		}
		return fmt.Errorf("%v: %s", runErr, msg)
	}
	for i := 0; i < 80; i++ {
		if e.pgReady() {
			e.startedPG = true
			e.m.setSvc("pg", "ok", fmt.Sprintf("就绪 · %d", e.cfg.PgPort))
			e.log("pg", "ok", "database system is ready to accept connections")
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("等待 pg_isready 超时")
}

func (e *engine) startPanel() error {
	if !fileExists(e.cfg.ArtexExe) {
		return errors.New("找不到 " + e.cfg.ArtexExe)
	}
	_ = os.MkdirAll(e.cfg.LogDir, 0o755)
	outF, err := os.OpenFile(filepath.Join(e.cfg.LogDir, "artex.out.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	errF, err := os.OpenFile(filepath.Join(e.cfg.LogDir, "artex.err.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		outF.Close()
		return err
	}
	cmd := exec.Command(e.cfg.ArtexExe, e.cfg.Args...)
	cmd.Dir = e.cfg.Home
	cmd.Env = append(os.Environ(), e.cfg.Env...)
	cmd.Stdout = outF
	cmd.Stderr = errF
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x00000008}
	e.log("panel", "info", "artex.exe "+strings.Join(e.cfg.Args, " "))
	if err := cmd.Start(); err != nil {
		outF.Close()
		errF.Close()
		return err
	}
	go func() {
		_ = cmd.Wait()
		outF.Close()
		errF.Close()
	}()
	e.m.setSvc("panel", "busy", fmt.Sprintf("启动中 · %d", e.cfg.PanelPort))
	return nil
}

func (e *engine) waitHealth(d time.Duration) bool {
	deadline := time.Now().Add(d)
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	url := fmt.Sprintf("http://127.0.0.1:%d/api/health", e.cfg.PanelPort)
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode == 200 && strings.Contains(string(body), "ok") {
				return true
			}
		}
		time.Sleep(400 * time.Millisecond)
	}
	return false
}

func (e *engine) finishRunning(label string) {
	if e.pgReady() {
		e.m.setSvc("pg", "ok", fmt.Sprintf("就绪 · %d", e.cfg.PgPort))
	}
	e.m.setSvc("panel", "ok", fmt.Sprintf("运行中 · %d", e.cfg.PanelPort))
	if portOpen(e.cfg.ProxyPort) {
		e.m.setSvc("proxy", "ok", fmt.Sprintf("监听 · %d", e.cfg.ProxyPort))
	} else {
		e.m.setSvc("proxy", "warn", "未监听")
	}
	if e.llmOK() {
		e.m.setSvc("llm", "ok", e.cfg.LlmEndpoint)
	} else {
		e.m.setSvc("llm", "err", "未监听")
	}
	el := label
	if el == "" && !e.startedAt.IsZero() {
		el = fmt.Sprintf("%.1fs", time.Since(e.startedAt).Seconds())
	}
	if el == "" {
		el = "—"
	}
	e.m.setSvc("time", "", el)
	e.m.set("running", 4, "就绪", fmt.Sprintf("127.0.0.1:%d", e.cfg.PanelPort), 1)
	e.log("launcher", "ok", fmt.Sprintf("health ok · 127.0.0.1:%d · %s", e.cfg.PanelPort, el))
}

func (e *engine) fail(reason string) {
	s := e.m.snap()
	e.m.setReason(reason)
	e.m.set("error", s.Index, "启动中断", "详见日志", s.Progress)
	e.log("launcher", "err", reason)
}

func (e *engine) Start() {
	e.mu.Lock()
	if e.busy {
		e.mu.Unlock()
		return
	}
	e.busy = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		e.busy = false
		e.mu.Unlock()
	}()

	e.startedAt = time.Now()
	e.m.setReason("")
	e.m.setSvc("time", "", "—")
	e.log("launcher", "info", "launcher start, dir="+e.cfg.Home)

	e.m.set("precheck", 1, "检查环境", fmt.Sprintf("端口 %d / %d / %d", e.cfg.PanelPort, e.cfg.ProxyPort, e.cfg.PgPort), 0.15)
	if portOpen(e.cfg.PanelPort) {
		e.log("launcher", "ok", fmt.Sprintf("%d 已在监听，直接进入运行态", e.cfg.PanelPort))
		if e.waitHealth(20 * time.Second) {
			e.finishRunning("已在运行")
			return
		}
		e.fail(fmt.Sprintf("检查环境失败：端口 %d 已被占用但健康检查未通过", e.cfg.PanelPort))
		return
	}
	e.log("launcher", "info", "端口空闲，继续启动流程")

	e.m.set("pg", 2, "启动 PostgreSQL", fmt.Sprint(e.cfg.PgPort), 0.40)
	if e.pgReady() {
		e.m.setSvc("pg", "ok", fmt.Sprintf("就绪 · %d", e.cfg.PgPort))
		e.log("pg", "ok", "PostgreSQL 已在运行")
	} else if err := e.startPG(); err != nil {
		e.m.setSvc("pg", "err", "启动失败")
		e.fail("启动 PostgreSQL 失败：" + err.Error())
		return
	}

	e.m.set("panel", 3, "启动 ARTX", "artex.exe", 0.65)
	if err := e.startPanel(); err != nil {
		e.m.setSvc("panel", "err", "启动失败")
		e.fail("启动 ARTX 失败：" + err.Error())
		return
	}

	e.m.set("health", 4, "健康检查", "GET /api/health", 0.85)
	if !e.waitHealth(90 * time.Second) {
		e.m.setSvc("panel", "err", "健康检查失败")
		e.fail("健康检查超时：/api/health 无响应")
		return
	}
	e.finishRunning("")
}

func (e *engine) Stop(keepPG bool) {
	e.mu.Lock()
	if e.busy {
		e.mu.Unlock()
		return
	}
	e.busy = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		e.busy = false
		e.mu.Unlock()
	}()

	e.m.set("stopping", 0, "正在停止服务", "", 0.5)
	e.log("launcher", "warn", "收到停止指令，关闭 artex.exe …")
	kill := exec.Command("taskkill", "/IM", "artex.exe", "/F")
	kill.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := kill.CombinedOutput(); err != nil {
		e.log("launcher", "info", "taskkill: "+strings.TrimSpace(string(out)))
	}
	for i := 0; i < 40 && portOpen(e.cfg.PanelPort); i++ {
		time.Sleep(250 * time.Millisecond)
	}
	e.m.setSvc("panel", "off", "未运行")
	e.m.setSvc("proxy", "off", "—")
	if e.startedPG && !keepPG {
		e.log("pg", "info", "pg_ctl -m fast stop")
		cmd := exec.Command(filepath.Join(e.cfg.PgBin, "pg_ctl.exe"), "-D", e.cfg.PgData, "-m", "fast", "stop")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if out, err := cmd.CombinedOutput(); err != nil {
			e.log("pg", "warn", "pg_ctl stop: "+strings.TrimSpace(string(out)))
		} else {
			e.m.setSvc("pg", "off", "未启动")
			e.startedPG = false
		}
	} else if e.startedPG {
		e.log("pg", "info", "保留 PostgreSQL 运行")
	}
	e.m.setSvc("time", "", "—")
	e.m.set("idle", 0, "", "", 0)
	e.log("launcher", "ok", "已停止")
}

func (e *engine) Probe() {
	if e.pgReady() {
		e.m.setSvc("pg", "ok", fmt.Sprintf("就绪 · %d", e.cfg.PgPort))
	}
	if e.llmOK() {
		e.m.setSvc("llm", "ok", e.cfg.LlmEndpoint)
	} else {
		e.m.setSvc("llm", "err", "未监听")
	}
	if portOpen(e.cfg.PanelPort) {
		e.log("launcher", "info", fmt.Sprintf("探测到 %d 已在监听", e.cfg.PanelPort))
		if e.waitHealth(8 * time.Second) {
			e.finishRunning("已在运行")
		} else {
			e.log("launcher", "warn", fmt.Sprintf("%d 在监听但健康检查未通过", e.cfg.PanelPort))
		}
		return
	}
	e.log("launcher", "info", fmt.Sprintf("%d 未监听 · 等待启动", e.cfg.PanelPort))
}

func levelOf(line string) string {
	low := strings.ToLower(line)
	switch {
	case strings.Contains(low, "error"), strings.Contains(low, "fatal"), strings.Contains(low, "panic"):
		return "err"
	case strings.Contains(low, "warn"):
		return "warn"
	case strings.Contains(low, "ready"), strings.Contains(low, "listening"), strings.Contains(low, "health ok"):
		return "ok"
	default:
		return "info"
	}
}

func (e *engine) loadTail(p, src string, n int) {
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return
	}
	off := st.Size() - 256*1024
	if off < 0 {
		off = 0
	}
	_, _ = f.Seek(off, io.SeekStart)
	data, _ := io.ReadAll(f)
	lines := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	for _, ln := range lines {
		ln = strings.TrimRight(ln, "\r")
		if strings.TrimSpace(ln) == "" {
			continue
		}
		lv := levelOf(ln)
		if strings.HasSuffix(p, "artex.err.log") {
			lv = "err"
		}
		e.logs.add(src, lv, ln)
		if src == "panel" {
			if i := strings.Index(ln, "version "); i >= 0 {
				tok := strings.Fields(strings.TrimSpace(ln[i+len("version "):]))
				if len(tok) > 0 {
					v := tok[0]
					if !strings.HasPrefix(v, "v") {
						v = "v" + v
					}
					e.m.setVersion(v)
				}
			}
		}
	}
}

func (e *engine) tailLoop() {
	files := map[string]string{
		filepath.Join(e.cfg.LogDir, "artex.out.log"): "panel",
		filepath.Join(e.cfg.LogDir, "artex.err.log"): "panel",
		filepath.Join(e.cfg.LogDir, "pg.out.log"):    "pg",
	}
	offsets := map[string]int64{}
	for f, src := range files {
		e.loadTail(f, src, 200)
		if st, err := os.Stat(f); err == nil {
			offsets[f] = st.Size()
		}
	}
	e.notify()
	ticker := time.NewTicker(700 * time.Millisecond)
	for range ticker.C {
		for f, src := range files {
			st, err := os.Stat(f)
			if err != nil {
				continue
			}
			off := offsets[f]
			if st.Size() < off {
				off = 0
			}
			if st.Size() == off {
				continue
			}
			fh, err := os.Open(f)
			if err != nil {
				continue
			}
			_, _ = fh.Seek(off, io.SeekStart)
			data, _ := io.ReadAll(fh)
			fh.Close()
			offsets[f] = off + int64(len(data))
			for _, ln := range strings.Split(strings.TrimRight(string(data), "\r\n"), "\n") {
				ln = strings.TrimRight(ln, "\r")
				if strings.TrimSpace(ln) == "" {
					continue
				}
				lv := levelOf(ln)
				if strings.HasSuffix(f, "artex.err.log") {
					lv = "err"
				}
				e.logs.add(src, lv, ln)
			}
			e.notify()
		}
	}
}
