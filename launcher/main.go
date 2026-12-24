package main

import (
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
)

//go:embed web/index.html
var uiHTML string

const (
	gwlStyle   = -16
	gwlWndProc = -4

	wsPopup        = 0x80000000
	wsVisible      = 0x10000000
	wsCaption      = 0x00C00000
	wsSysMenu      = 0x00080000
	wsThickFrame   = 0x00040000
	wsMinimizeBox  = 0x00020000
	wsMaximizeBox  = 0x00010000
	wsClipChildren = 0x02000000
	wsClipSiblings = 0x04000000

	swpNoZOrder     = 0x0004
	swpNoActivate   = 0x0010
	swpFrameChanged = 0x0020
	swpShowWindow   = 0x0040

	wmClose         = 0x0010
	wmNCLButtonDown = 0x00A1
	htCaption       = 2

	swMinimize = 6

	smCxScreen = 0
	smCyScreen = 1
	logPixelsX = 88

	mbYesNoCancel  = 0x00000003
	mbIconQuestion = 0x00000020
	mbIconError    = 0x00000010
	idYes          = 6
	idNo           = 7

	hkcu          = 0x80000001
	keyQueryValue = 0x0001
	keySetValue   = 0x0002
	regSz         = 1

	pmRemove = 0x0001
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	pSetProcessDpiAwarenessContext = user32.NewProc("SetProcessDpiAwarenessContext")
	pSetProcessDPIAware            = user32.NewProc("SetProcessDPIAware")
	pGetSystemMetrics              = user32.NewProc("GetSystemMetrics")
	pGetDC                         = user32.NewProc("GetDC")
	pReleaseDC                     = user32.NewProc("ReleaseDC")
	pGetDeviceCaps                 = gdi32.NewProc("GetDeviceCaps")
	pGetWindowLongPtrW             = user32.NewProc("GetWindowLongPtrW")
	pSetWindowLongPtrW             = user32.NewProc("SetWindowLongPtrW")
	pSetWindowLongW                = user32.NewProc("SetWindowLongW")
	pCallWindowProcW               = user32.NewProc("CallWindowProcW")
	pSetWindowPos                  = user32.NewProc("SetWindowPos")
	pShowWindow                    = user32.NewProc("ShowWindow")
	pPostMessageW                  = user32.NewProc("PostMessageW")
	pSendMessageW                  = user32.NewProc("SendMessageW")
	pPeekMessageW                  = user32.NewProc("PeekMessageW")
	pTranslateMessage              = user32.NewProc("TranslateMessage")
	pDispatchMessageW              = user32.NewProc("DispatchMessageW")
	pReleaseCapture                = user32.NewProc("ReleaseCapture")
	pMessageBoxW                   = user32.NewProc("MessageBoxW")
	pGetWindowRect                 = user32.NewProc("GetWindowRect")
	pPrintWindow                   = user32.NewProc("PrintWindow")
	pCreateMutexW                  = kernel32.NewProc("CreateMutexW")
	pShellExecuteW                 = shell32.NewProc("ShellExecuteW")
	pRegOpenKeyExW                 = advapi32.NewProc("RegOpenKeyExW")
	pRegSetValueExW                = advapi32.NewProc("RegSetValueExW")
	pRegDeleteValueW               = advapi32.NewProc("RegDeleteValueW")
	pRegQueryValueExW              = advapi32.NewProc("RegQueryValueExW")
	pRegCloseKey                   = advapi32.NewProc("RegCloseKey")
	pSetForegroundWindow            = user32.NewProc("SetForegroundWindow")
	pBringWindowToTop               = user32.NewProc("BringWindowToTop")

	pCreateCompatibleDC = gdi32.NewProc("CreateCompatibleDC")
	pCreateDIBSection   = gdi32.NewProc("CreateDIBSection")
	pSelectObject       = gdi32.NewProc("SelectObject")
	pBitBlt             = gdi32.NewProc("BitBlt")
	pDeleteObject       = gdi32.NewProc("DeleteObject")
	pDeleteDC           = gdi32.NewProc("DeleteDC")
)

type point struct{ X, Y int32 }

type rect struct{ Left, Top, Right, Bottom int32 }

type msg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

/* ───────── JSON 视图 ───────── */

type svcView struct {
	S string `json:"s"`
	V string `json:"v"`
}

type snapView struct {
	State    string             `json:"state"`
	Index    int                `json:"index"`
	Step     string             `json:"step"`
	Detail   string             `json:"detail"`
	Progress float64            `json:"progress"`
	Reason   string             `json:"reason"`
	Version  string             `json:"version"`
	Svc      map[string]svcView `json:"svc"`
}

type cfgView struct {
	Home        string   `json:"home"`
	ArtexExe    string   `json:"artexExe"`
	PgBin       string   `json:"pgBin"`
	PgData      string   `json:"pgData"`
	PgPort      int      `json:"pgPort"`
	PanelPort   int      `json:"panelPort"`
	ProxyPort   int      `json:"proxyPort"`
	LlmEndpoint string   `json:"llmEndpoint"`
	Args        []string `json:"args"`
	Env         []string `json:"env"`
}

type prefView struct {
	Theme      string `json:"theme"`
	Mode       string `json:"mode"`
	Motion     bool   `json:"motion"`
	Autostart  bool   `json:"autostart"`
	Autoopen   bool   `json:"autoopen"`
	AgentWatch bool   `json:"agentWatch"`
}

type logView struct {
	TS  string `json:"ts"`
	Src string `json:"src"`
	LV  string `json:"lv"`
	Msg string `json:"msg"`
}

type payload struct {
	Snap      snapView  `json:"snap"`
	Cfg       cfgView   `json:"cfg"`
	Pref      prefView  `json:"pref"`
	Logs      []logView `json:"logs"`
	ResetLogs bool      `json:"resetLogs"`
	Agent     agentView `json:"agent"`
}

/* ───────── 应用 ───────── */

type ui struct {
	w    webview2.WebView
	hwnd uintptr

	cfg   config
	m     *model
	logs  *logStore
	eng   *engine
	agent *agentSession
	deps  *depManager

	mu     sync.Mutex
	pref   prefs
	cursor int

	pending atomic.Bool
}

var (
	gApp        *ui
	gPrevProc   uintptr
	gAllowClose bool
	subProcCb   = syscall.NewCallback(subProc)
)

func busyState(st string) bool {
	switch st {
	case "precheck", "pg", "panel", "health", "stopping":
		return true
	}
	return false
}

func (u *ui) snapView() snapView {
	s := u.m.snap()
	v := snapView{
		State: s.State, Index: s.Index, Step: s.Step, Detail: s.Detail,
		Progress: s.Progress, Reason: s.Reason, Version: s.Version,
		Svc: map[string]svcView{},
	}
	for k, sv := range s.Svc {
		v.Svc[k] = svcView{sv.S, sv.V}
	}
	return v
}

func (u *ui) buildPayload(reset bool) payload {
	u.mu.Lock()
	defer u.mu.Unlock()

	lines := u.logs.snapshot()
	start := u.cursor
	if reset {
		start = 0
	}
	if start > len(lines) {
		start = len(lines)
	}
	if len(lines)-start > 800 {
		start = len(lines) - 800
	}
	views := make([]logView, 0, len(lines)-start)
	for _, ln := range lines[start:] {
		views = append(views, logView{ln.TS.Format("15:04:05"), ln.Src, ln.LV, ln.Msg})
	}
	u.cursor = len(lines)

	return payload{
		Snap: u.snapView(),
		Cfg: cfgView{
			Home: u.cfg.Home, ArtexExe: u.cfg.ArtexExe, PgBin: u.cfg.PgBin, PgData: u.cfg.PgData,
			PgPort: u.cfg.PgPort, PanelPort: u.cfg.PanelPort, ProxyPort: u.cfg.ProxyPort,
			LlmEndpoint: u.cfg.LlmEndpoint, Args: u.cfg.Args, Env: u.cfg.Env,
		},
		Pref:      prefView{u.pref.Theme, u.pref.Mode, u.pref.Motion, u.pref.AutoStart, u.pref.AutoOpen, u.pref.AgentWatch},
		Logs:      views,
		ResetLogs: reset,
		Agent:     agentViewOrEmpty(u.agent),
	}
}

func (u *ui) pushWith(reset bool) {
	if u.w == nil {
		return
	}
	b, err := json.Marshal(u.buildPayload(reset))
	if err != nil {
		return
	}
	u.w.Eval("if (window.artxPush) { window.artxPush(" + string(b) + "); }")
}

// notify 由 engine 在任意 goroutine 调用：合并后切回 UI 线程推送。
func (u *ui) notify() {
	if u.w == nil {
		return
	}
	if u.pending.CompareAndSwap(false, true) {
		time.AfterFunc(60*time.Millisecond, func() {
			u.pending.Store(false)
			u.w.Dispatch(func() { u.pushWith(false) })
		})
	}
}

func agentViewOrEmpty(a *agentSession) agentView {
	if a == nil {
		return agentView{}
	}
	return a.Status()
}

func (u *ui) agentEmit(events []map[string]any) {
	if u.w == nil || len(events) == 0 {
		return
	}
	b, err := json.Marshal(events)
	if err != nil {
		return
	}
	js := "if (window.artxAgentEvent) { window.artxAgentEvent(" + string(b) + "); }"
	u.w.Dispatch(func() { u.w.Eval(js) })
}

func (u *ui) depEmit(ev map[string]any) {
	if u.w == nil || ev == nil {
		return
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	js := "if (window.artxDepEvent) { window.artxDepEvent(" + string(b) + "); }"
	u.w.Dispatch(func() { u.w.Eval(js) })
}

func (u *ui) agentLog(src, lv, msg string) {
	u.logs.add(src, lv, msg)
	u.notify()
}

func (u *ui) getPref() prefs {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.pref
}

func (u *ui) updatePref(fn func(p *prefs)) {
	u.mu.Lock()
	fn(&u.pref)
	p := u.pref
	u.mu.Unlock()
	savePrefs(p)
	u.notify()
}

func (u *ui) openConsole() {
	url, _ := syscall.UTF16PtrFromString(fmt.Sprintf("http://127.0.0.1:%d", u.cfg.PanelPort))
	verb, _ := syscall.UTF16PtrFromString("open")
	pShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(url)), 0, 0, 1)
}

func (u *ui) startFlow() {
	u.eng.Start()
	if !u.getPref().AutoOpen {
		return
	}
	for i := 0; i < 600; i++ {
		st := u.m.snap().State
		if st == "running" {
			u.openConsole()
			return
		}
		if st == "error" || st == "idle" {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func (u *ui) onClose() {
	st := u.m.snap().State
	if st == "running" || busyState(st) {
		r := messageBox("退出 ARTX 启动器", "ARTX 正在运行。\n\n是：保留服务并退出启动器\n否：停止服务并退出\n取消：返回", mbYesNoCancel|mbIconQuestion)
		switch r {
		case idYes:
			u.quit()
		case idNo:
			go func() {
				u.eng.Stop(false)
				u.quit()
			}()
		}
		return
	}
	u.quit()
}

func (u *ui) pushDeps() {
	if u.deps == nil {
		return
	}
	u.deps.Async(true)
}

func (u *ui) autoStartAgent() {
	t := time.NewTicker(1500 * time.Millisecond)
	defer t.Stop()
	auto := false
	for range t.C {
		running := u.m.snap().State == "running"
		if running && !auto {
			auto = true
			if u.agent != nil && !u.agent.Running() {
				if err := u.agent.Start(); err != nil {
					u.logs.add("agent", "warn", "Agent 自动启动跳过："+err.Error())
					u.notify()
				}
			}
		}
		if !running {
			auto = false
		}
	}
}

func (u *ui) quit() {
	if u.agent != nil {
		u.agent.Stop()
	}
	gAllowClose = true
	pPostMessageW.Call(u.hwnd, wmClose, 0, 0)
}

func (u *ui) bind() {
	bind := func(name string, f interface{}) {
		if err := u.w.Bind(name, f); err != nil {
			fmt.Println("bind", name, err)
		}
	}
	bind("getSnapshot", func() (payload, error) { return u.buildPayload(true), nil })
	bind("start", func() error { go u.startFlow(); return nil })
	bind("stop", func() error { go u.eng.Stop(false); return nil })
	bind("openConsole", func() error { u.openConsole(); return nil })
	bind("clearLogs", func() error {
		u.logs.clear()
		u.mu.Lock()
		u.cursor = 0
		u.mu.Unlock()
		u.pushWith(true)
		return nil
	})
	bind("prefThemeViolet", func() error { u.updatePref(func(p *prefs) { p.Theme = "violet" }); return nil })
	bind("prefThemeCrimson", func() error { u.updatePref(func(p *prefs) { p.Theme = "crimson" }); return nil })
	bind("prefMotionOn", func() error { u.updatePref(func(p *prefs) { p.Motion = true }); return nil })
	bind("prefMotionOff", func() error { u.updatePref(func(p *prefs) { p.Motion = false }); return nil })
	bind("prefAutostartToggle", func() error {
		u.updatePref(func(p *prefs) { p.AutoStart = !p.AutoStart })
		setAutostart(u.getPref().AutoStart)
		return nil
	})
	bind("prefAutoopenToggle", func() error { u.updatePref(func(p *prefs) { p.AutoOpen = !p.AutoOpen }); return nil })
	bind("winDrag", func() error {
		pReleaseCapture.Call()
		pSendMessageW.Call(u.hwnd, wmNCLButtonDown, htCaption, 0)
		return nil
	})
	bind("winMinimize", func() error { pShowWindow.Call(u.hwnd, swMinimize); return nil })
	bind("requestClose", func() error { u.onClose(); return nil })
	bind("agentStart", func() error {
		if u.agent == nil {
			return fmt.Errorf("agent 未初始化")
		}
		return u.agent.Start()
	})
	bind("agentStop", func() error {
		if u.agent != nil {
			u.agent.Stop()
		}
		return nil
	})
	bind("agentSend", func(text string) error {
		if u.agent == nil {
			return fmt.Errorf("agent 未初始化")
		}
		if !u.agent.Running() {
			if err := u.agent.Start(); err != nil {
				return err
			}
		}
		return u.agent.Send(text)
	})
	bind("agentAbort", func() error {
		if u.agent == nil {
			return fmt.Errorf("agent 未初始化")
		}
		return u.agent.Abort()
	})
	bind("agentNew", func() error {
		if u.agent == nil {
			return fmt.Errorf("agent 未初始化")
		}
		return u.agent.NewSession()
	})
	bind("agentConfirm", func(id string, ok bool) error {
		if u.agent == nil {
			return fmt.Errorf("agent 未初始化")
		}
		return u.agent.Confirm(id, ok)
	})
	bind("agentValue", func(id string, value string) error {
		if u.agent == nil {
			return fmt.Errorf("agent 未初始化")
		}
		return u.agent.Value(id, value)
	})
	bind("agentCancel", func(id string) error {
		if u.agent == nil {
			return fmt.Errorf("agent 未初始化")
		}
		return u.agent.Cancel(id)
	})
	bind("agentStatus", func() (agentView, error) {
		return agentViewOrEmpty(u.agent), nil
	})

	/* ── Agent 配置 / 模型 / Keeper ── */
	bind("agentConfigGet", func() (map[string]any, error) {
		if u.agent == nil {
			return nil, fmt.Errorf("agent 未初始化")
		}
		return map[string]any{
			"config":       u.agent.Config(),
			"levels":       u.agent.ThinkingLevels(),
			"allLevels":    agentThinkingLevels,
			"configPath":   agentConfigPath(),
			"keeperPath":   keeperPath(),
			"defaultModel": agentDefaultModel,
			"autoModel":    agentAutoModel,
			"defaultBase":  agentDefaultBaseURL,
		}, nil
	})
	bind("agentConfigSet", func(next agentConfig) (map[string]any, error) {
		if u.agent == nil {
			return nil, fmt.Errorf("agent 未初始化")
		}
		restart, err := u.agent.ApplyConfig(next, true)
		if err != nil {
			return nil, err
		}
		if restart && u.agent.Running() {
			go func() {
				if err := u.agent.Restart(); err != nil {
					u.logs.add("agent", "err", "Agent 重启失败："+err.Error())
					u.notify()
				}
			}()
		}
		return map[string]any{"restart": restart, "config": u.agent.Config()}, nil
	})
	bind("agentConfigReset", func() (agentConfig, error) {
		if u.agent == nil {
			return agentConfig{}, fmt.Errorf("agent 未初始化")
		}
		if _, err := u.agent.ApplyConfig(defaultAgentConfig(), true); err != nil {
			return agentConfig{}, err
		}
		return u.agent.Config(), nil
	})
	bind("agentRestart", func() error {
		if u.agent == nil {
			return fmt.Errorf("agent 未初始化")
		}
		go func() {
			if err := u.agent.Restart(); err != nil {
				u.logs.add("agent", "err", "Agent 重启失败："+err.Error())
				u.notify()
			}
		}()
		return nil
	})
	bind("agentModels", func() (agentModelsResult, error) {
		if u.agent == nil {
			return agentModelsResult{}, fmt.Errorf("agent 未初始化")
		}
		return u.agent.Models(), nil
	})
	bind("agentTest", func(baseURL, apiKeyRef string) (agentModelsResult, error) {
		key := ""
		if u.agent != nil && apiKeyRef != "" {
			if v, err := u.agent.keeper.Reveal(apiKeyRef); err == nil {
				key = v
			}
		}
		return fetchAgentModels(baseURL, key), nil
	})
	bind("keeperList", func() ([]keeperEntry, error) {
		if u.agent == nil {
			return nil, fmt.Errorf("agent 未初始化")
		}
		return u.agent.keeper.List(), nil
	})
	bind("keeperAdd", func(name, kind, value, note string) error {
		if u.agent == nil {
			return fmt.Errorf("agent 未初始化")
		}
		return u.agent.keeper.Set(name, kind, value, note)
	})
	bind("keeperDelete", func(name string) error {
		if u.agent == nil {
			return fmt.Errorf("agent 未初始化")
		}
		return u.agent.keeper.Delete(name)
	})
	bind("keeperReveal", func(name string) (string, error) {
		if u.agent == nil {
			return "", fmt.Errorf("agent 未初始化")
		}
		return u.agent.keeper.Reveal(name)
	})
	bind("prefAgentWatchToggle", func() error {
		u.updatePref(func(p *prefs) { p.AgentWatch = !p.AgentWatch })
		return nil
	})
	bind("prefModeDark", func() error { u.updatePref(func(p *prefs) { p.Mode = "dark" }); return nil })
	bind("prefModeLight", func() error { u.updatePref(func(p *prefs) { p.Mode = "light" }); return nil })

	/* ── 依赖管理 ── */
	bind("depList", func() (depSnapshot, error) {
		if u.deps == nil {
			return depSnapshot{}, fmt.Errorf("依赖管理未初始化")
		}
		return u.deps.Async(false), nil
	})
	bind("depRefresh", func() (depSnapshot, error) {
		if u.deps == nil {
			return depSnapshot{}, fmt.Errorf("依赖管理未初始化")
		}
		return u.deps.Async(true), nil
	})
	bind("depInstall", func(id string) error {
		if u.deps == nil {
			return fmt.Errorf("依赖管理未初始化")
		}
		return u.deps.Start(id, "install")
	})
	bind("depUninstall", func(id string) error {
		if u.deps == nil {
			return fmt.Errorf("依赖管理未初始化")
		}
		return u.deps.Start(id, "uninstall")
	})
	bind("depCancel", func(id string) error {
		if u.deps == nil {
			return fmt.Errorf("依赖管理未初始化")
		}
		return u.deps.Cancel(id)
	})
}

/* ───────── 窗口 ───────── */

func enableDpi() {
	if pSetProcessDpiAwarenessContext.Find() == nil {
		pSetProcessDpiAwarenessContext.Call(^uintptr(3))
		return
	}
	if pSetProcessDPIAware.Find() == nil {
		pSetProcessDPIAware.Call()
	}
}

func windowSize() (int, int) {
	sx, _, _ := pGetSystemMetrics.Call(smCxScreen)
	sy, _, _ := pGetSystemMetrics.Call(smCyScreen)
	scale := 1.0
	if hdc, _, _ := pGetDC.Call(0); hdc != 0 {
		dpi, _, _ := pGetDeviceCaps.Call(hdc, logPixelsX)
		pReleaseDC.Call(0, hdc)
		if dpi > 0 {
			scale = float64(dpi) / 96.0
		}
	}
	bw, bh := 1600.0*scale, 900.0*scale
	if maxW := float64(sx) * 0.94; bw > maxW {
		k := maxW / bw
		bw *= k
		bh *= k
	}
	if maxH := float64(sy) * 0.90; bh > maxH {
		k := maxH / bh
		bw *= k
		bh *= k
	}
	w, h := int(bw), int(bh)
	if w < 1100 {
		w = 1100
	}
	if h < 620 {
		h = 620
	}
	return w, h
}

// styleWindow 去掉系统标题栏，做成无畏契约式的无边框固定尺寸窗口。
func (u *ui) styleWindow(w, h int) {
	style, _, _ := pGetWindowLongPtrW.Call(u.hwnd, uintptr(gwlStyleIdx))
	style &^= uintptr(wsCaption | wsSysMenu | wsThickFrame | wsMinimizeBox | wsMaximizeBox)
	style |= uintptr(wsPopup | wsVisible | wsClipChildren | wsClipSiblings)
	pSetWindowLongPtrW.Call(u.hwnd, uintptr(gwlStyleIdx), style)

	sx, _, _ := pGetSystemMetrics.Call(smCxScreen)
	sy, _, _ := pGetSystemMetrics.Call(smCyScreen)
	x := (int(sx) - w) / 2
	y := (int(sy) - h) / 2
	pSetWindowPos.Call(u.hwnd, 0, uintptr(int(x)), uintptr(int(y)), uintptr(w), uintptr(h),
		uintptr(swpNoZOrder|swpNoActivate|swpFrameChanged|swpShowWindow))
}

func subProc(hwnd uintptr, message uint32, wp, lp uintptr) uintptr {
	if message == wmClose && !gAllowClose {
		if gApp != nil {
			gApp.onClose()
		}
		return 0
	}
	r, _, _ := pCallWindowProcW.Call(gPrevProc, hwnd, uintptr(message), wp, lp)
	return r
}

// installSubclass 只为接管 WM_CLOSE（Alt+F4 / 任务栏关闭也要走确认）。
func (u *ui) installSubclass() {
	if pSetWindowLongPtrW.Find() == nil {
		prev, _, _ := pSetWindowLongPtrW.Call(u.hwnd, uintptr(gwlWndProcIdx), subProcCb)
		gPrevProc = prev
		return
	}
	prev, _, _ := pSetWindowLongW.Call(u.hwnd, uintptr(gwlWndProcIdx), subProcCb)
	gPrevProc = prev
}

func messageBox(title, text string, style uint32) int {
	t, _ := syscall.UTF16PtrFromString(text)
	c, _ := syscall.UTF16PtrFromString(title)
	r, _, _ := pMessageBoxW.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), uintptr(style))
	return int(r)
}

func pump(d time.Duration) {
	deadline := time.Now().Add(d)
	var m msg
	for time.Now().Before(deadline) {
		r, _, _ := pPeekMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0, pmRemove)
		if r != 0 {
			pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		} else {
			time.Sleep(4 * time.Millisecond)
		}
	}
}

func newWebview(debug bool, w, h int) webview2.WebView {
	dataPath := filepath.Join(os.Getenv("LOCALAPPDATA"), "ARTX-Launcher", "WebView2")
	return webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     debug,
		DataPath:  dataPath,
		AutoFocus: true,
		WindowOptions: webview2.WindowOptions{
			Title:  "ARTX 启动器",
			Width:  uint(w),
			Height: uint(h),
			Center: true,
		},
	})
}

/* ───────── 开机自启（HKCU Run） ───────── */

func regRunKey() uintptr {
	sub, _ := syscall.UTF16PtrFromString("Software\\Microsoft\\Windows\\CurrentVersion\\Run")
	var h uintptr
	pRegOpenKeyExW.Call(hkcu, uintptr(unsafe.Pointer(sub)), 0, keyQueryValue|keySetValue, uintptr(unsafe.Pointer(&h)))
	return h
}

func autostartEnabled() bool {
	h := regRunKey()
	if h == 0 {
		return false
	}
	defer pRegCloseKey.Call(h)
	name, _ := syscall.UTF16PtrFromString("ARTX-Launcher")
	var typ uint32
	var size uint32 = 512
	buf := make([]uint16, 256)
	r, _, _ := pRegQueryValueExW.Call(h, uintptr(unsafe.Pointer(name)), 0, uintptr(unsafe.Pointer(&typ)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	return r == 0
}

func setAutostart(on bool) {
	h := regRunKey()
	if h == 0 {
		return
	}
	defer pRegCloseKey.Call(h)
	name, _ := syscall.UTF16PtrFromString("ARTX-Launcher")
	if !on {
		pRegDeleteValueW.Call(h, uintptr(unsafe.Pointer(name)))
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	val, _ := syscall.UTF16FromString(exe)
	pRegSetValueExW.Call(h, uintptr(unsafe.Pointer(name)), 0, regSz, uintptr(unsafe.Pointer(&val[0])), uintptr(len(val)*2))
}

/* ───────── 入口 ───────── */

func runGUI(debug bool) {
	enableDpi()
	name, _ := syscall.UTF16PtrFromString("Local\\ARTXLauncherMutex")
	mutex, _, err := pCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(name)))
	if mutex != 0 && err == syscall.ERROR_ALREADY_EXISTS {
		return
	}

	cfg := defaultConfig()
	u := &ui{cfg: cfg, m: newModel(), logs: &logStore{}, pref: loadPrefs()}
	u.pref.AutoStart = autostartEnabled()
	gApp = u
	u.eng = newEngine(cfg, u.m, u.logs, u.notify)
	u.agent = newAgentSession(cfg, u.agentEmit, u.agentLog, func() bool { return u.getPref().AgentWatch })
	u.deps = newDepManager(cfg, u.depEmit, u.agentLog)
	go u.deps.Async(true)

	winW, winH := windowSize()
	w := newWebview(debug, winW, winH)
	if w == nil {
		messageBox("ARTX 启动器", "无法初始化 WebView2（Chromium）运行时。\n请安装 Microsoft Edge WebView2 Runtime 后重试。", mbIconError)
		return
	}
	u.w = w
	u.hwnd = uintptr(w.Window())
	u.styleWindow(winW, winH)
	u.installSubclass()
	u.bind()
	w.SetHtml(uiHTML)

	go u.eng.tailLoop()
	go u.eng.Probe()
	go u.autoStartAgent()
	go u.pushDeps()
	w.Run()
}

func seedLogs(l *logStore) {
	l.add("launcher", "info", "launcher start, dir=D:\\ARTEX")
	l.add("launcher", "info", "检查端口 8787 / 8788 / 55432 … 空闲")
	l.add("pg", "info", "pg_ctl -D D:\\ARTEX\\pgdata -o \"-p 55432\" start")
	l.add("pg", "ok", "database system is ready to accept connections")
	l.add("panel", "info", "artex.exe -dev-insecure-no-isolation")
	l.add("panel", "ok", "listening on 127.0.0.1:8787")
	l.add("panel", "warn", "sandbox off：本机降级模式，无 uid 隔离")
	l.add("launcher", "ok", "health ok · 127.0.0.1:8787 · 5.2s")
	l.add("launcher", "err", "示例错误行：启动 PostgreSQL 失败：数据目录被其他进程锁定")
}

func runShots(dir string) {
	enableDpi()
	cfg := defaultConfig()
	u := &ui{cfg: cfg, m: newModel(), logs: &logStore{}, pref: prefs{Theme: "violet", Mode: "dark", Motion: true, AgentWatch: true}}
	gApp = u
	u.deps = newDepManager(cfg, nil, nil)
	_ = os.MkdirAll(dir, 0o755)

	winW, winH := windowSize()
	w := newWebview(false, winW, winH)
	if w == nil {
		fmt.Println("SHOTS webview2 init failed")
		return
	}
	u.w = w
	u.hwnd = uintptr(w.Window())
	u.styleWindow(winW, winH)
	u.installSubclass()
	u.bind()
	seedLogs(u.logs)
	w.SetHtml(uiHTML)
	pump(4000)

	states := []struct {
		name, state string
		idx        int
		step, det  string
		prog       float64
	}{
		{"launch-idle", "idle", 0, "", "", 0},
		{"launch-precheck", "precheck", 1, "检查环境", "端口 8787 / 8788 / 55432", 0.15},
		{"launch-pg", "pg", 2, "启动 PostgreSQL", "55432", 0.4},
		{"launch-panel", "panel", 3, "启动 ARTX", "artex.exe", 0.65},
		{"launch-health", "health", 4, "健康检查", "GET /api/health", 0.85},
		{"launch-running", "running", 4, "就绪", "127.0.0.1:8787", 1},
		{"launch-error", "error", 2, "启动中断", "详见日志", 0.4},
	}
	shoot := func(name string) {
		pump(900)
		if err := captureWindow(u.hwnd, filepath.Join(dir, name+".png")); err != nil {
			fmt.Println("CAPTURE ERR", name, err)
		}
	}
	for _, s := range states {
		u.m.set(s.state, s.idx, s.step, s.det, s.prog)
		switch s.state {
		case "running":
			u.m.setSvc("pg", "ok", "就绪 · 55432")
			u.m.setSvc("panel", "ok", "运行中 · 8787")
			u.m.setSvc("proxy", "ok", "监听 · 8788")
			u.m.setSvc("llm", "ok", "127.0.0.1:3425")
			u.m.setSvc("time", "", "5.2s")
		case "error":
			u.m.setReason("启动 PostgreSQL 失败：数据目录被其他进程锁定")
			u.m.setSvc("pg", "err", "启动失败")
		default:
			u.m.setReason("")
			u.m.setSvc("pg", "off", "未启动")
			u.m.setSvc("panel", "off", "未运行")
			u.m.setSvc("proxy", "off", "—")
			u.m.setSvc("time", "", "—")
		}
		u.pushWith(true)
		shoot(s.name)
	}

	w.Eval("window.artxTab && window.artxTab('logs')")
	shoot("logs")
	w.Eval("window.artxTab && window.artxTab('settings')")
	shoot("settings")

	seed := []map[string]any{
		{"t": "status", "running": true, "busy": false, "model": "magpie/group/auto-deepseek-v4-1-flash", "token": true},
		{"t": "message", "text": "## 当前态势\n\n- 任务 **7** 运行中，覆盖 mock.local\n- 发现 3 条高危：SQL 注入 / 任意文件读取 / 默认口令\n\n\x60\x60\x60http\nGET /admin/api/users?id=1 HTTP/1.1\nHost: mock.local\n\x60\x60\x60\n建议先验证注入点，再与文件读取组合利用。"},
		{"t": "tool_start", "id": "t1", "name": "artx_list_findings", "args": "{\"severity\":\"high\"}"},
		{"t": "tool_end", "id": "t1", "name": "artx_list_findings", "isError": false, "text": "{\"items\":[{\"id\":\"12\",\"name\":\"SQL injection\",\"severity\":\"high\"}]}"},
		{"t": "alert", "kind": "finding", "title": "新增 1 个高危漏洞", "text": "[ARTX 自动告警] 新增高危漏洞：\n- #12 [high] SQL injection（任务 7）", "prompt": "分析 #12", "sent": false},
	}
	if b, err := json.Marshal(seed); err == nil {
		w.Eval("window.artxAgentEvent && window.artxAgentEvent(" + string(b) + ")")
	}
	shoot("agent")
	w.Eval("window.artxTab && window.artxTab('deps')")
	shoot("deps")
	if u.deps != nil {
		snap := u.deps.Snapshot(false)
		if b, err := json.Marshal(map[string]any{"t": "dep_snapshot", "snapshot": snap}); err == nil {
			w.Eval("window.artxDepEvent && window.artxDepEvent(" + string(b) + ")")
		}
	}
	pump(2500)
	shoot("deps-filled")
	w.Eval("window.artxTab && window.artxTab('launch')")
	u.mu.Lock()
	u.pref.Mode = "light"
	u.mu.Unlock()
	u.pushWith(false)
	shoot("light")
	u.mu.Lock()
	u.pref.Mode = "dark"
	u.pref.Theme = "crimson"
	u.mu.Unlock()
	u.pushWith(false)
	shoot("crimson")

	fmt.Println("SHOTS", dir, winW, winH)
}

func runEngineTest(keepPG bool) {
	cfg := defaultConfig()
	m := newModel()
	logs := &logStore{}
	eng := newEngine(cfg, m, logs, nil)
	done := make(chan struct{})
	go func() {
		last := ""
		for {
			select {
			case <-done:
				return
			default:
			}
			s := m.snap()
			key := s.State + "|" + s.Step
			if key != last {
				fmt.Printf("[%s] state=%s step=%s detail=%s progress=%.2f\n",
					time.Now().Format("15:04:05"), s.State, s.Step, s.Detail, s.Progress)
				last = key
			}
			time.Sleep(150 * time.Millisecond)
		}
	}()
	fmt.Println("CFG home=" + cfg.Home + " artex=" + cfg.ArtexExe + " pgbin=" + cfg.PgBin)
	eng.Start()
	s := m.snap()
	fmt.Println("RESULT state=" + s.State + " reason=" + s.Reason)
	if s.State == "running" {
		eng.Stop(keepPG)
	}
	close(done)
	fmt.Println("FINAL state=" + m.snap().State)
}

func runAgentTest() {
	cfg := defaultConfig()
	m := newModel()
	logs := &logStore{}
	eng := newEngine(cfg, m, logs, func() {})
	fmt.Println("CFG home=" + cfg.Home + " panel=" + strconv.Itoa(cfg.PanelPort))
	eng.Start()
	if st := m.snap().State; st != "running" {
		fmt.Println("ENGINE state=" + st + " reason=" + m.snap().Reason)
		return
	}
	fmt.Println("ENGINE running; agent.token exists:", fileExists(filepath.Join(cfg.Home, "agent.token")))
	done := make(chan struct{}, 4)
	var a *agentSession
	emit := func(evs []map[string]any) {
		for _, ev := range evs {
			b, _ := json.Marshal(ev)
			fmt.Println("EV " + string(b))
			switch ev["t"] {
			case "confirm":
				if id, ok := ev["id"].(string); ok {
					go func() {
						time.Sleep(300 * time.Millisecond)
						_ = a.Confirm(id, true)
					}()
				}
			case "settled":
				select {
				case done <- struct{}{}:
				default:
				}
			}
		}
	}
	a = newAgentSession(cfg, emit, func(src, lv, msg string) { fmt.Println("LOG[" + lv + "] " + msg) }, func() bool { return false })
	if err := a.Start(); err != nil {
		fmt.Println("AGENT START ERR: " + err.Error())
		eng.Stop(false)
		return
	}
	time.Sleep(3 * time.Second)
	fmt.Println("SEND")
	_ = a.Send("调用 artx_overview 工具，然后用两句话汇报版本、任务总数与漏洞总数。")
	select {
	case <-done:
		fmt.Println("SETTLED")
	case <-time.After(150 * time.Second):
		fmt.Println("TIMEOUT waiting settled")
	}
	time.Sleep(500 * time.Millisecond)
	a.Stop()
	eng.Stop(false)
	fmt.Println("AGENT TEST DONE final=" + m.snap().State)
}

func runDepsAction(id, action string) {
	done := make(chan map[string]any, 1)
	d := newDepManager(defaultConfig(), func(ev map[string]any) {
		if ev["t"] != "dep_job" {
			return
		}
		if ev["phase"] == "log" || ev["phase"] == "start" {
			if txt, ok := ev["text"].(string); ok {
				fmt.Println(txt)
			}
			return
		}
		select {
		case done <- ev:
		default:
		}
	}, func(src, lv, msg string) { fmt.Println("[" + lv + "] " + msg) })

	if err := d.Start(id, action); err != nil {
		fmt.Println("ERR " + err.Error())
		os.Exit(1)
	}
	select {
	case ev := <-done:
		if ev["phase"] == "error" {
			fmt.Println("FAILED " + fmt.Sprint(ev["text"]))
			os.Exit(1)
		}
		fmt.Println("OK " + fmt.Sprint(ev["text"]))
		if st, ok := ev["status"].(string); ok {
			fmt.Println("STATUS " + st)
		}
	case <-time.After(25 * time.Minute):
		fmt.Println("TIMEOUT")
		os.Exit(1)
	}
}

func main() {
	debug := flag.Bool("debug", false, "启用 WebView2 开发者工具与右键菜单")
	shots := flag.String("shots", "", "无交互渲染各状态截图到目录")
	engineTest := flag.Bool("engine-test", false, "无界面执行一次真实启动/停止流程")
	agentTest := flag.Bool("agent-test", false, "无界面执行一次 ARTX Agent 端到端测试（启动服务→启动 Agent→提问→停止）")
	depsDump := flag.Bool("deps-dump", false, "探测依赖并把 JSON 打到标准输出后退出")
	depsInstall := flag.String("deps-install", "", "安装指定依赖 id（见 -deps-dump）后退出")
	depsUninstall := flag.String("deps-uninstall", "", "卸载指定依赖 id（见 -deps-dump）后退出")
	keepPG := flag.Bool("keep-pg", true, "engine-test 停止时保留 PostgreSQL")
	flag.Parse()

	switch {
	case *shots != "":
		runShots(*shots)
	case *engineTest:
		runEngineTest(*keepPG)
	case *agentTest:
		runAgentTest()
	case *depsDump:
		d := newDepManager(defaultConfig(), nil, func(src, lv, msg string) { fmt.Println("[" + lv + "] " + msg) })
		fmt.Println(d.depExportJSON())
	case *depsInstall != "":
		runDepsAction(*depsInstall, "install")
	case *depsUninstall != "":
		runDepsAction(*depsUninstall, "uninstall")
	default:
		runGUI(*debug)
	}
}

var gwlStyleIdx = int(gwlStyle)
var gwlWndProcIdx = int(gwlWndProc)
