package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	agentDefaultProvider = "magpie"
	agentDefaultModel    = "group/auto-deepseek-v4-1-flash"
	agentWatchInterval   = 30 * time.Second
	agentMaxEventText    = 8000
)

// agentView is the JSON shape the launcher UI receives for the Agent panel.
type agentView struct {
	Running      bool   `json:"running"`
	Starting     bool   `json:"starting"`
	Busy         bool   `json:"busy"`
	Error        string `json:"error,omitempty"`
	Model        string `json:"model,omitempty"`
	Thinking     string `json:"thinking,omitempty"`
	AutoModel    bool   `json:"autoModel"`
	AutoThinking bool   `json:"autoThinking"`
	Panel        string `json:"panel"`
	Token        bool   `json:"token"`
	Node         string `json:"node,omitempty"`
	Dir          string `json:"dir,omitempty"`
}

type agentSession struct {
	cfg     config
	emit    func([]map[string]any)
	logf    func(src, lv, msg string)
	watchOn func() bool

	mu       sync.Mutex
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	running  bool
	starting bool
	busy     bool
	stopping bool
	errMsg   string
	reqSeq   int

	outMu sync.Mutex
	queue []map[string]any
	wake  chan struct{}

	seen      map[string]bool
	seenCombo map[string]bool
	seeded    bool

	keeper  *keeper
	conf    agentConfig
	pending map[string]string // RPC 请求 id -> 标签
	models  []agentModelInfo
	levels  []string
}

func newAgentSession(cfg config, emit func([]map[string]any), logf func(string, string, string), watchOn func() bool) *agentSession {
	a := &agentSession{
		cfg: cfg, emit: emit, logf: logf, watchOn: watchOn,
		wake:     make(chan struct{}, 1),
		seen:     map[string]bool{}, seenCombo: map[string]bool{},
		keeper:   newKeeper(),
		conf:     loadAgentConfig(),
		pending:  map[string]string{},
		levels:   agentThinkingLevels,
	}
	if !fileExists(agentConfigPath()) {
		_ = saveAgentConfig(a.conf)
	}
	a.loadSeen()
	go a.flushLoop()
	go a.watchLoop()
	go a.requestLoop()
	return a
}

/* ---------- event plumbing ---------- */

func (a *agentSession) push(ev map[string]any) {
	a.outMu.Lock()
	a.queue = append(a.queue, ev)
	if len(a.queue) > 4000 {
		a.queue = a.queue[len(a.queue)-4000:]
	}
	a.outMu.Unlock()
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *agentSession) flushLoop() {
	t := time.NewTicker(60 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-a.wake:
		case <-t.C:
		}
		a.flush()
	}
}

func (a *agentSession) flush() {
	a.outMu.Lock()
	if len(a.queue) == 0 {
		a.outMu.Unlock()
		return
	}
	batch := a.queue
	a.queue = nil
	a.outMu.Unlock()
	if a.emit != nil {
		a.emit(batch)
	}
}

func (a *agentSession) log(lv, msg string) {
	if a.logf != nil {
		a.logf("agent", lv, msg)
	}
}

func (a *agentSession) pushStatus() {
	v := a.Status()
	a.push(map[string]any{
		"t": "status", "running": v.Running, "starting": v.Starting, "busy": v.Busy,
		"error": v.Error, "model": v.Model, "token": v.Token, "panel": v.Panel,
	})
}

/* ---------- status / paths ---------- */

func agentModelID() string {
	if v := strings.TrimSpace(os.Getenv("ARTX_AGENT_MODEL")); v != "" {
		return v
	}
	return agentDefaultModel
}

func agentProvider() string {
	if v := strings.TrimSpace(os.Getenv("ARTX_AGENT_PROVIDER")); v != "" {
		return v
	}
	return agentDefaultProvider
}

func launcherConfigDir() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = os.TempDir()
	}
	return filepath.Join(d, "ARTX-Launcher")
}

func agentConfigDir() string {
	return filepath.Join(launcherConfigDir(), "agent")
}

func (a *agentSession) tokenPaths() []string {
	home := a.cfg.Home
	return []string{
		filepath.Join(home, "agent.token"),
		filepath.Join(home, "keys", "agent.token"),
	}
}

func (a *agentSession) readToken() string {
	if v := strings.TrimSpace(os.Getenv("ARTX_AGENT_TOKEN")); v != "" {
		return v
	}
	for _, p := range a.tokenPaths() {
		if b, err := os.ReadFile(p); err == nil {
			if v := strings.TrimSpace(string(b)); v != "" {
				return v
			}
		}
	}
	return ""
}

func (a *agentSession) Status() agentView {
	a.mu.Lock()
	running, starting, busy, errMsg := a.running, a.starting, a.busy, a.errMsg
	a.mu.Unlock()
	v := agentView{
		Running: running, Starting: starting, Busy: busy, Error: errMsg,
		Panel: fmt.Sprintf("http://127.0.0.1:%d", a.cfg.PanelPort),
		Token: a.readToken() != "",
		Node:  findNodeExe(),
		Dir:   findAgentRoot(),
	}
	conf := a.Config()
	v.AutoModel = conf.AutoModel
	v.AutoThinking = conf.Thinking == agentThinkingAuto
	if running {
		v.Model = conf.Provider + "/" + conf.effectiveModel()
		v.Thinking = conf.effectiveThinking()
	}
	return v
}

func (a *agentSession) Running() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.running
}

func (a *agentSession) isBusy() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.busy
}

func findNodeExe() string {
	cands := []string{}
	if v := strings.TrimSpace(os.Getenv("ARTX_NODE")); v != "" {
		cands = append(cands, v)
	}
	if p, err := exec.LookPath("node"); err == nil {
		cands = append(cands, p)
	}
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = "C:\\Program Files"
	}
	cands = append(cands, filepath.Join(pf, "nodejs", "node.exe"))
	if la := os.Getenv("LOCALAPPDATA"); la != "" {
		cands = append(cands, filepath.Join(la, "Programs", "nodejs", "node.exe"))
	}
	for _, c := range cands {
		if fileExists(c) {
			return c
		}
	}
	return ""
}

func findAgentRoot() string {
	cands := []string{}
	if v := strings.TrimSpace(os.Getenv("ARTX_AGENT_DIR")); v != "" {
		cands = append(cands, v)
	}
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		cands = append(cands, filepath.Join(d, "launcher-agent"), filepath.Join(d, "agent"))
	}
	if wd, err := os.Getwd(); err == nil {
		cands = append(cands, filepath.Join(wd, "launcher", "agent"), filepath.Join(wd, "agent"))
	}
	marker := filepath.Join("node_modules", "@earendil-works", "pi-coding-agent", "dist", "bundle", "cli.js")
	for _, c := range cands {
		if c != "" && fileExists(filepath.Join(c, marker)) {
			return c
		}
	}
	return ""
}


/* ---------- lifecycle ---------- */

func (a *agentSession) Start() error {
	a.mu.Lock()
	if a.running || a.starting {
		a.mu.Unlock()
		return nil
	}
	a.starting = true
	a.errMsg = ""
	a.mu.Unlock()

	err := a.start()

	a.mu.Lock()
	a.starting = false
	if err != nil {
		a.errMsg = err.Error()
	}
	a.mu.Unlock()
	if err != nil {
		a.log("err", err.Error())
		a.pushStatus()
		return err
	}
	a.pushStatus()
	return nil
}

func (a *agentSession) start() error {
	root := findAgentRoot()
	if root == "" {
		return errors.New("找不到 Agent 运行时：把 launcher/agent 复制到启动器目录下的 launcher-agent")
	}
	node := findNodeExe()
	if node == "" {
		return errors.New("未找到 Node.js（需要 >=22.19）：安装 Node.js 或设置 ARTX_NODE")
	}
	token := a.readToken()
	if token == "" {
		return errors.New("未找到 agent.token：先启动一次 ARTX（后端会在安装目录生成 agent.token）")
	}
	cli := filepath.Join(root, "node_modules", "@earendil-works", "pi-coding-agent", "dist", "bundle", "cli.js")
	if !fileExists(cli) {
		return errors.New("Agent 运行时缺少 PI CLI：" + cli)
	}
	ext := filepath.Join(root, "extension", "artx-operator.mjs")
	if !fileExists(ext) {
		return errors.New("Agent 运行时缺少扩展：" + ext)
	}
	promptFile := filepath.Join(root, "prompts", "artx-operator.md")

	home := agentConfigDir()
	if err := os.MkdirAll(home, 0o755); err != nil {
		return errors.New("创建 Agent 配置目录失败：" + err.Error())
	}
	conf := a.Config()
	apiKey := a.apiKey()
	models := fetchAgentModels(conf.BaseURL, apiKey)
	a.mu.Lock()
	if models.OK {
		a.models = models.Models
	}
	a.mu.Unlock()
	if !models.OK {
		a.log("warn", "拉取模型列表失败："+models.Error+"（仅使用当前模型）")
	}
	if err := writeAgentModels(home, conf, apiKey, a.modelList()); err != nil {
		return errors.New("写入 models.json 失败：" + err.Error())
	}
	settings := filepath.Join(home, "settings.json")
	_ = os.WriteFile(settings, []byte(fmt.Sprintf("{\n  \"compaction\": { \"enabled\": %t },\n  \"retry\": { \"enabled\": %t }\n}\n", conf.AutoCompaction, conf.AutoRetry)), 0o644)

	provider := conf.Provider
	model := conf.effectiveModel()
	args := []string{
		cli, "--mode", "rpc", "--no-session", "--no-approve",
		"--no-extensions", "--no-mcp", "--no-skills", "--no-prompt-templates", "--no-themes", "--no-context-files",
		"--provider", provider, "--model", provider + "/" + model,
		"--thinking", conf.effectiveThinking(),
		"-e", ext,
	}
	if fileExists(promptFile) {
		args = append(args, "--system-prompt", promptFile)
	}
	if conf.AutoModel || conf.Thinking == agentThinkingAuto {
		note := filepath.Join(home, "auto-note.md")
		_ = os.WriteFile(note, []byte(autoModeNote), 0o644)
		args = append(args, "--append-system-prompt", note)
	}

	cmd := exec.Command(node, args...)
	cmd.Dir = a.cfg.Home
	if st, err := os.Stat(cmd.Dir); err != nil || !st.IsDir() {
		cmd.Dir = root
	}
	cmd.Env = append(os.Environ(),
		"PI_CODING_AGENT_DIR="+home,
		fmt.Sprintf("ARTX_PANEL_URL=http://127.0.0.1:%d", a.cfg.PanelPort),
		"ARTX_AGENT_TOKEN="+token,
		"ARTX_AGENT_CONFIG="+agentConfigPath(),
		"ARTX_AGENT_REQUESTS="+requestsPath(),
		"ARTX_AGENT_RESPONSES="+responsesPath(),
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("启动 PI 失败：%v", err)
	}

	a.mu.Lock()
	a.cmd = cmd
	a.stdin = stdin
	a.running = true
	a.busy = false
	a.stopping = false
	a.mu.Unlock()
	a.log("ok", "PI RPC 已启动 pid="+strconv.Itoa(cmd.Process.Pid)+" · "+provider+"/"+model)

	go a.readLoop(stdout)
	go a.stderrLoop(stderr)
	go func(c *exec.Cmd) {
		err := c.Wait()
		a.mu.Lock()
		stopping := a.stopping
		a.running = false
		a.busy = false
		a.stdin = nil
		a.cmd = nil
		if !stopping {
			msg := "PI 进程退出"
			if err != nil {
				msg += "：" + err.Error()
			}
			a.errMsg = msg
		}
		a.mu.Unlock()
		if !stopping {
			a.log("warn", "PI 进程已退出")
			a.push(map[string]any{"t": "exit", "error": "PI 进程已退出"})
		}
		a.pushStatus()
	}(cmd)

	a.send("get_state", map[string]any{"type": "get_state"}, "state")
	a.send("levels", map[string]any{"type": "get_available_thinking_levels"}, "levels")
	a.send("models", map[string]any{"type": "get_available_models"}, "models")
	return nil
}

func (a *agentSession) Stop() {
	a.mu.Lock()
	stdin := a.stdin
	cmd := a.cmd
	a.stopping = true
	a.mu.Unlock()
	if stdin != nil {
		_ = stdin.Close()
	}
	if cmd != nil && cmd.Process != nil {
		killTree(cmd.Process.Pid)
	}
	a.log("info", "Agent 已停止")
	a.pushStatus()
}

func killTree(pid int) {
	k := exec.Command("taskkill", "/PID", strconv.Itoa(pid), "/T", "/F")
	k.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = k.Run()
}

/* ---------- RPC IO ---------- */

func (a *agentSession) nextID() string {
	a.mu.Lock()
	a.reqSeq++
	n := a.reqSeq
	a.mu.Unlock()
	return "r" + strconv.Itoa(n)
}

func (a *agentSession) writeJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	a.mu.Lock()
	w := a.stdin
	a.mu.Unlock()
	if w == nil {
		return errors.New("Agent 未启动")
	}
	_, err = w.Write(append(b, 10))
	return err
}

func (a *agentSession) Send(text string) error {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	a.mu.Lock()
	running, busy := a.running, a.busy
	a.mu.Unlock()
	if !running {
		return errors.New("Agent 未启动")
	}
	cmd := map[string]any{"id": a.nextID(), "type": "prompt", "message": text}
	if busy {
		cmd["streamingBehavior"] = "followUp"
	}
	return a.writeJSON(cmd)
}

func (a *agentSession) Abort() error {
	return a.writeJSON(map[string]any{"type": "abort"})
}

func (a *agentSession) NewSession() error {
	if err := a.writeJSON(map[string]any{"id": a.nextID(), "type": "new_session"}); err != nil {
		return err
	}
	a.push(map[string]any{"t": "reset"})
	return nil
}

func (a *agentSession) Confirm(id string, ok bool) error {
	return a.writeJSON(map[string]any{"type": "extension_ui_response", "id": id, "confirmed": ok})
}

func (a *agentSession) Value(id, value string) error {
	return a.writeJSON(map[string]any{"type": "extension_ui_response", "id": id, "value": value})
}

func (a *agentSession) Cancel(id string) error {
	return a.writeJSON(map[string]any{"type": "extension_ui_response", "id": id, "cancelled": true})
}

func (a *agentSession) readLoop(r io.Reader) {
	br := bufio.NewReaderSize(r, 1<<20)
	for {
		line, err := br.ReadBytes(10)
		if len(line) > 0 {
			a.handleLine(bytes.TrimRight(line, "\r\n"))
		}
		if err != nil {
			return
		}
	}
}

func (a *agentSession) stderrLoop(r io.Reader) {
	br := bufio.NewReaderSize(r, 1<<18)
	for {
		line, err := br.ReadBytes(10)
		if len(line) > 0 {
			s := strings.TrimSpace(string(bytes.TrimRight(line, "\r\n")))
			if s != "" {
				a.log("warn", s)
			}
		}
		if err != nil {
			return
		}
	}
}

// rawJSONArray reads a string array nested under data.<field>.
func rawJSONArray(m map[string]json.RawMessage, key, field string) []string {
	raw, ok := m[key]
	if !ok {
		return nil
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return nil
	}
	return rawStrings(obj, field)
}

func rawStr(m map[string]json.RawMessage, k string) string {
	if v, ok := m[k]; ok {
		var s string
		if json.Unmarshal(v, &s) == nil {
			return s
		}
	}
	return ""
}

func rawBool(m map[string]json.RawMessage, k string) bool {
	if v, ok := m[k]; ok {
		var b bool
		if json.Unmarshal(v, &b) == nil {
			return b
		}
	}
	return false
}

func rawStrings(m map[string]json.RawMessage, k string) []string {
	if v, ok := m[k]; ok {
		var s []string
		if json.Unmarshal(v, &s) == nil {
			return s
		}
	}
	return nil
}

func clipRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf("\n...[截断 %d 字符]", len(r)-max)
}

func contentText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &blocks) != nil {
		return ""
	}
	parts := make([]string, 0, len(blocks))
	for _, b := range blocks {
		if b.Type == "text" && b.Text != "" {
			parts = append(parts, b.Text)
		}
	}
	return strings.Join(parts, "")
}

func toolResultText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var r struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return ""
	}
	parts := make([]string, 0, len(r.Content))
	for _, c := range r.Content {
		if c.Text != "" {
			parts = append(parts, c.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func (a *agentSession) handleLine(line []byte) {
	if len(line) == 0 {
		return
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(line, &m) != nil {
		return
	}
	switch rawStr(m, "type") {
	case "agent_start":
		a.mu.Lock()
		a.busy = true
		a.mu.Unlock()
		a.push(map[string]any{"t": "start"})
		a.pushStatus()
	case "agent_settled":
		a.mu.Lock()
		a.busy = false
		a.mu.Unlock()
		a.push(map[string]any{"t": "settled", "aborted": rawBool(m, "aborted")})
		a.pushStatus()
	case "message_update":
		var upd struct {
			AssistantMessageEvent struct {
				Type  string `json:"type"`
				Delta string `json:"delta"`
			} `json:"assistantMessageEvent"`
		}
		if json.Unmarshal(line, &upd) != nil {
			return
		}
		switch upd.AssistantMessageEvent.Type {
		case "text_delta":
			a.push(map[string]any{"t": "delta", "text": upd.AssistantMessageEvent.Delta})
		case "thinking_delta":
			a.push(map[string]any{"t": "thinking", "text": upd.AssistantMessageEvent.Delta})
		}
	case "message_end":
		var env struct {
			Message struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		}
		if json.Unmarshal(line, &env) != nil {
			return
		}
		if env.Message.Role == "assistant" {
			a.push(map[string]any{"t": "message", "text": contentText(env.Message.Content)})
		}
	case "tool_execution_start":
		a.push(map[string]any{
			"t": "tool_start", "id": rawStr(m, "toolCallId"), "name": rawStr(m, "toolName"),
			"args": string(m["args"]),
		})
	case "tool_execution_end":
		a.push(map[string]any{
			"t": "tool_end", "id": rawStr(m, "toolCallId"), "name": rawStr(m, "toolName"),
			"isError": rawBool(m, "isError"),
			"text":    clipRunes(toolResultText(m["result"]), agentMaxEventText),
		})
	case "extension_ui_request":
		method := rawStr(m, "method")
		id := rawStr(m, "id")
		switch method {
		case "confirm":
			a.push(map[string]any{"t": "confirm", "id": id, "title": rawStr(m, "title"), "message": rawStr(m, "message")})
		case "select":
			a.push(map[string]any{"t": "select", "id": id, "title": rawStr(m, "title"), "options": rawStrings(m, "options")})
		case "input", "editor":
			a.push(map[string]any{"t": "input", "id": id, "title": rawStr(m, "title"), "placeholder": rawStr(m, "placeholder")})
		case "notify":
			a.push(map[string]any{"t": "notice", "text": rawStr(m, "message"), "level": rawStr(m, "notifyType")})
		}
	case "response":
		id := rawStr(m, "id")
		a.mu.Lock()
		tag := a.pending[id]
		delete(a.pending, id)
		a.mu.Unlock()
		if !rawBool(m, "success") {
			a.push(map[string]any{"t": "error", "text": rawStr(m, "error"), "tag": tag})
			return
		}
		switch tag {
		case "state":
			a.push(map[string]any{"t": "agent_state", "state": string(m["data"])})
		case "levels":
			if lv := rawJSONArray(m, "data", "levels"); len(lv) > 0 {
				a.mu.Lock()
				a.levels = lv
				a.mu.Unlock()
			}
			a.push(map[string]any{"t": "thinking_levels", "data": string(m["data"])})
		case "models":
			a.push(map[string]any{"t": "agent_models", "data": string(m["data"])})
		case "set_model", "set_thinking", "auto_compaction", "auto_retry", "modes":
			a.push(map[string]any{"t": "agent_applied", "tag": tag, "data": string(m["data"])})
		}
	}
}

/* ---------- auto watch ---------- */

type watchAsset struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

type watchFinding struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	Severity  string       `json:"severity"`
	Status    string       `json:"status"`
	VulnClass string       `json:"vulnclass"`
	TaskID    string       `json:"task_id"`
	Summary   string       `json:"summary"`
	TS        string       `json:"ts"`
	Assets    []watchAsset `json:"assets"`
}

type watchResp struct {
	Items []watchFinding `json:"items"`
	Total int            `json:"total"`
}

type comboFinding struct {
	TaskID  string
	Classes []string
}

func (a *agentSession) watchLoop() {
	time.Sleep(8 * time.Second)
	for {
		if a.watchOn != nil && a.watchOn() {
			a.pollFindings()
		}
		time.Sleep(agentWatchInterval)
	}
}

func (a *agentSession) pollFindings() {
	token := a.readToken()
	if token == "" {
		return
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/api/agent/findings?page=1&limit=100&sort=time", a.cfg.PanelPort)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return
	}
	var out watchResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&out); err != nil {
		return
	}
	a.processFindings(out.Items)
}

func findingLive(f watchFinding) bool {
	st := strings.ToLower(strings.TrimSpace(f.Status))
	switch st {
	case "false_positive", "duplicate", "ignored":
		return false
	}
	return true
}

func (a *agentSession) processFindings(items []watchFinding) {
	a.mu.Lock()
	baseline := !a.seeded
	fresh := make([]watchFinding, 0, 8)
	for _, f := range items {
		if f.ID == "" {
			continue
		}
		if a.seen[f.ID] {
			continue
		}
		a.seen[f.ID] = true
		if !baseline {
			fresh = append(fresh, f)
		}
	}
	a.seeded = true
	a.mu.Unlock()
	if baseline {
		a.detectCombos(items, true)
		a.saveSeen()
		return
	}
	high := make([]watchFinding, 0, len(fresh))
	for _, f := range fresh {
		if !findingLive(f) {
			continue
		}
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		if sev == "critical" || sev == "high" {
			high = append(high, f)
		}
	}
	combos := a.detectCombos(items, false)
	a.saveSeen()
	if len(high) == 0 && len(combos) == 0 {
		return
	}
	a.raiseAlert(high, combos)
}

func (a *agentSession) detectCombos(items []watchFinding, seedOnly bool) []comboFinding {
	byTask := map[string]map[string]bool{}
	hasHigh := map[string]bool{}
	for _, f := range items {
		if f.TaskID == "" || f.VulnClass == "" || !findingLive(f) {
			continue
		}
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		if sev != "critical" && sev != "high" && sev != "medium" {
			continue
		}
		if byTask[f.TaskID] == nil {
			byTask[f.TaskID] = map[string]bool{}
		}
		byTask[f.TaskID][f.VulnClass] = true
		if sev == "critical" || sev == "high" {
			hasHigh[f.TaskID] = true
		}
	}
	var out []comboFinding
	for task, set := range byTask {
		if !hasHigh[task] || len(set) < 2 {
			continue
		}
		classes := make([]string, 0, len(set))
		for c := range set {
			classes = append(classes, c)
		}
		sort.Strings(classes)
		sig := task + "|" + strings.Join(classes, ",")
		a.mu.Lock()
		seen := a.seenCombo[sig]
		a.seenCombo[sig] = true
		a.mu.Unlock()
		if seen || seedOnly {
			continue
		}
		out = append(out, comboFinding{TaskID: task, Classes: classes})
	}
	return out
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func assetLabels(assets []watchAsset) string {
	if len(assets) == 0 {
		return ""
	}
	labels := make([]string, 0, 2)
	for i, a := range assets {
		if i >= 2 {
			break
		}
		if a.Label != "" {
			labels = append(labels, a.Label)
		}
	}
	if len(labels) == 0 {
		return ""
	}
	return "，资产 " + strings.Join(labels, " / ")
}

func (a *agentSession) raiseAlert(high []watchFinding, combos []comboFinding) {
	var b strings.Builder
	title := ""
	if len(high) > 0 {
		title = fmt.Sprintf("新增 %d 个高危漏洞", len(high))
		b.WriteString("[ARTX 自动告警] 新增高危/严重漏洞：\n")
		for i, f := range high {
			if i >= 10 {
				b.WriteString(fmt.Sprintf("- …另有 %d 条\n", len(high)-10))
				break
			}
			b.WriteString(fmt.Sprintf("- #%s [%s] %s（任务 %s，状态 %s，类型 %s%s）\n",
				f.ID, f.Severity, f.Name, orDash(f.TaskID), orDash(f.Status), orDash(f.VulnClass), assetLabels(f.Assets)))
		}
	}
	if len(combos) > 0 {
		if title == "" {
			title = "发现组合利用候选"
		}
		b.WriteString("\n[ARTX 自动告警] 组合作战线索（同一任务存在多类漏洞）：\n")
		for i, c := range combos {
			if i >= 5 {
				break
			}
			b.WriteString(fmt.Sprintf("- 任务 %s 同时存在：%s\n", c.TaskID, strings.Join(c.Classes, "、")))
		}
	}
	b.WriteString("\n请用 artx_get_finding / artx_get_evidence 核实证据，评估可利用性与组合利用路径，给出下一步建议；需要派生任务、复测或扩 scope 时调用对应写工具（会先请操作员确认）。")
	prompt := b.String()
	sent := false
	if a.Running() && a.watchOn != nil && a.watchOn() {
		if err := a.Send(prompt); err == nil {
			sent = true
		}
	}
	a.push(map[string]any{
		"t": "alert", "kind": "finding", "title": title, "text": prompt, "prompt": prompt, "sent": sent,
	})
	a.log("warn", "自动告警："+title)
}

/* ---------- seen state ---------- */

type seenFile struct {
	Findings []string `json:"findings"`
	Combos   []string `json:"combos"`
}

func (a *agentSession) seenPath() string {
	return filepath.Join(launcherConfigDir(), "agent", "seen.json")
}

func (a *agentSession) loadSeen() {
	b, err := os.ReadFile(a.seenPath())
	if err != nil {
		return
	}
	var f seenFile
	if json.Unmarshal(b, &f) != nil {
		return
	}
	a.mu.Lock()
	for _, id := range f.Findings {
		a.seen[id] = true
	}
	for _, c := range f.Combos {
		a.seenCombo[c] = true
	}
	a.seeded = true
	a.mu.Unlock()
}

func (a *agentSession) saveSeen() {
	a.mu.Lock()
	ids := make([]string, 0, len(a.seen))
	for k := range a.seen {
		ids = append(ids, k)
	}
	combos := make([]string, 0, len(a.seenCombo))
	for k := range a.seenCombo {
		combos = append(combos, k)
	}
	a.mu.Unlock()
	sort.Strings(ids)
	if len(ids) > 3000 {
		ids = ids[len(ids)-3000:]
	}
	sort.Strings(combos)
	if len(combos) > 800 {
		combos = combos[len(combos)-800:]
	}
	b, err := json.MarshalIndent(seenFile{Findings: ids, Combos: combos}, "", " ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(a.seenPath()), 0o755)
	_ = os.WriteFile(a.seenPath(), b, 0o644)
}


/* ---------- 配置 / 模型 / 思考 ---------- */

const autoModeNote = `
## 自主选型（已开启）

当前会话允许你自行选择模型与思考强度：

- artx_agent_config — 读取当前配置、可用模型与思考档位
- artx_set_model — 切换模型（会请操作员确认）
- artx_set_thinking — 切换思考强度（会请操作员确认）

按任务性质选择：侦察/枚举用轻量模型 + low；漏洞验证与利用链推演用强模型 + high/xhigh；
纯格式整理用 minimal。切换前先说明理由，切换后继续当前任务。
`

// Config returns the persisted agent configuration.
func (a *agentSession) Config() agentConfig {
	a.mu.Lock()
	c := a.conf
	a.mu.Unlock()
	return c
}

func (a *agentSession) apiKey() string {
	if ref := a.Config().APIKeyRef; ref != "" && a.keeper != nil {
		if v, err := a.keeper.Reveal(ref); err == nil && v != "" {
			return v
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTX_AGENT_API_KEY")); v != "" {
		return v
	}
	return "artx-local"
}

func (a *agentSession) modelList() []agentModelInfo {
	a.mu.Lock()
	models := append([]agentModelInfo(nil), a.models...)
	a.mu.Unlock()
	conf := a.Config()
	want := conf.effectiveModel()
	found := false
	for _, m := range models {
		if m.ID == want {
			found = true
		}
	}
	if !found {
		models = append([]agentModelInfo{{
			ID: want, Name: want, Provider: conf.Provider,
			ContextWindow: 1048576, MaxTokens: conf.MaxTokens, Reasoning: true, Source: "config",
		}}, models...)
	}
	return models
}

// writeAgentModels writes PI's models.json from the live gateway list.
func writeAgentModels(dir string, conf agentConfig, apiKey string, models []agentModelInfo) error {
	list := make([]map[string]any, 0, len(models))
	for _, m := range models {
		if m.ID == "" {
			continue
		}
		entry := map[string]any{
			"id":            m.ID,
			"name":          firstNonEmpty(m.Name, m.ID),
			"reasoning":     m.Reasoning,
			"contextWindow": firstNonZero(m.ContextWindow, 1048576),
			"maxTokens":     firstNonZero(m.MaxTokens, conf.MaxTokens),
		}
		list = append(list, entry)
	}
	doc := map[string]any{
		"$schema": "https://pi.dev/schemas/models.schema.json",
		"providers": map[string]any{
			conf.Provider: map[string]any{
				"name":    "ARTX LLM Gateway",
				"baseUrl": conf.BaseURL,
				"api":     "openai-completions",
				"apiKey":  apiKey,
				"models":  list,
			},
		},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "models.json"), b, 0o600)
}

// send writes an RPC command and remembers its tag for the response.
func (a *agentSession) send(tag string, cmd map[string]any, tagName string) error {
	id := a.nextID()
	cmd["id"] = id
	a.mu.Lock()
	a.pending[id] = tagName
	a.mu.Unlock()
	return a.writeJSON(cmd)
}

func (a *agentSession) SetModel(provider, modelID string) error {
	if !a.Running() {
		return errors.New("Agent 未启动")
	}
	if provider == "" {
		provider = a.Config().Provider
	}
	return a.send("set_model", map[string]any{"type": "set_model", "provider": provider, "modelId": modelID}, "set_model")
}

func (a *agentSession) SetThinking(level string) error {
	if !a.Running() {
		return errors.New("Agent 未启动")
	}
	ok := false
	for _, l := range agentThinkingLevels {
		if l == level {
			ok = true
		}
	}
	if !ok {
		return fmt.Errorf("未知思考强度：%s", level)
	}
	return a.send("set_thinking", map[string]any{"type": "set_thinking_level", "level": level}, "set_thinking")
}

func (a *agentSession) SetAutoCompaction(on bool) error {
	if !a.Running() {
		return errors.New("Agent 未启动")
	}
	return a.send("auto_compaction", map[string]any{"type": "set_auto_compaction", "enabled": on}, "auto_compaction")
}

func (a *agentSession) SetAutoRetry(on bool) error {
	if !a.Running() {
		return errors.New("Agent 未启动")
	}
	return a.send("auto_retry", map[string]any{"type": "set_auto_retry", "enabled": on}, "auto_retry")
}

func (a *agentSession) SetModes(steering, followUp string) error {
	if !a.Running() {
		return errors.New("Agent 未启动")
	}
	if steering != "" {
		if err := a.send("modes", map[string]any{"type": "set_steering_mode", "mode": steering}, "modes"); err != nil {
			return err
		}
	}
	if followUp != "" {
		if err := a.send("modes", map[string]any{"type": "set_follow_up_mode", "mode": followUp}, "modes"); err != nil {
			return err
		}
	}
	return nil
}

// ApplyConfig persists the config and applies what can be applied live.
func (a *agentSession) ApplyConfig(next agentConfig, persist bool) (restart bool, err error) {
	prev := a.Config()
	next = next.normalized()
	if persist {
		if err := saveAgentConfig(next); err != nil {
			return false, err
		}
	}
	a.mu.Lock()
	a.conf = next
	a.mu.Unlock()

	restart = next.BaseURL != prev.BaseURL || next.APIKeyRef != prev.APIKeyRef ||
		next.Provider != prev.Provider || next.MaxTokens != prev.MaxTokens ||
		next.AutoModel != prev.AutoModel

	if !a.Running() {
		return restart, nil
	}
	if !restart {
		if next.effectiveModel() != prev.effectiveModel() {
			if err := a.SetModel(next.Provider, next.effectiveModel()); err != nil {
				return restart, err
			}
		}
		if next.effectiveThinking() != prev.effectiveThinking() {
			if err := a.SetThinking(next.effectiveThinking()); err != nil {
				return restart, err
			}
		}
		if next.AutoCompaction != prev.AutoCompaction {
			_ = a.SetAutoCompaction(next.AutoCompaction)
		}
		if next.AutoRetry != prev.AutoRetry {
			_ = a.SetAutoRetry(next.AutoRetry)
		}
		if next.SteeringMode != prev.SteeringMode || next.FollowUpMode != prev.FollowUpMode {
			_ = a.SetModes(next.SteeringMode, next.FollowUpMode)
		}
	}
	a.pushStatus()
	return restart, nil
}

func (a *agentSession) Restart() error {
	a.Stop()
	time.Sleep(600 * time.Millisecond)
	return a.Start()
}

// Models fetches the gateway model list (for the settings UI).
func (a *agentSession) Models() agentModelsResult {
	conf := a.Config()
	return fetchAgentModels(conf.BaseURL, a.apiKey())
}

func (a *agentSession) ThinkingLevels() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.levels) == 0 {
		return agentThinkingLevels
	}
	return a.levels
}

/* ---------- Agent 自配置请求 ---------- */

func (a *agentSession) requestLoop() {
	t := time.NewTicker(1200 * time.Millisecond)
	defer t.Stop()
	for range t.C {
		f := readRequests()
		if len(f.Requests) == 0 {
			continue
		}
		responses := make([]agentResponse, 0, len(f.Requests))
		for _, req := range f.Requests {
			responses = append(responses, a.handleRequest(req))
		}
		writeResponses(responses)
		clearRequests()
		conf := a.Config()
		a.push(map[string]any{"t": "agent_config", "config": conf})
		a.pushStatus()
	}
}

func (a *agentSession) handleRequest(req agentRequest) agentResponse {
	res := agentResponse{ID: req.ID, At: time.Now().Format(time.RFC3339)}
	conf := a.Config()
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "get_config":
		res.OK = true
		c := conf
		res.Config = &c
	case "set_model":
		if req.Model == "" {
			res.Error = "model 不能为空"
			break
		}
		conf.AutoModel = req.Model == agentAutoModel
		if !conf.AutoModel {
			conf.Model = req.Model
		}
		if req.Provider != "" {
			conf.Provider = req.Provider
		}
		restart, err := a.ApplyConfig(conf, true)
		if err != nil {
			res.Error = err.Error()
			break
		}
		if restart && a.Running() {
			if err := a.Restart(); err != nil {
				res.Error = err.Error()
				break
			}
		}
		res.OK = true
		res.Applied = conf.Provider + "/" + conf.effectiveModel()
		c := conf
		res.Config = &c
	case "set_thinking":
		level := strings.ToLower(strings.TrimSpace(req.Level))
		if level != agentThinkingAuto {
			ok := false
			for _, l := range agentThinkingLevels {
				if l == level {
					ok = true
				}
			}
			if !ok {
				res.Error = "未知思考强度：" + req.Level
				break
			}
		}
		conf.Thinking = level
		if _, err := a.ApplyConfig(conf, true); err != nil {
			res.Error = err.Error()
			break
		}
		res.OK = true
		res.Applied = conf.effectiveThinking()
		c := conf
		res.Config = &c
	case "set_auto_compaction", "set_auto_retry":
		if req.Enabled == nil {
			res.Error = "enabled 不能为空"
			break
		}
		if req.Action == "set_auto_compaction" {
			conf.AutoCompaction = *req.Enabled
		} else {
			conf.AutoRetry = *req.Enabled
		}
		if _, err := a.ApplyConfig(conf, true); err != nil {
			res.Error = err.Error()
			break
		}
		res.OK = true
		c := conf
		res.Config = &c
	default:
		res.Error = "未知操作：" + req.Action
	}
	if res.Error != "" {
		a.log("warn", "Agent 自配置请求失败："+res.Error)
	} else if res.Applied != "" {
		a.log("ok", "Agent 自行切换："+res.Applied)
	}
	return res
}
