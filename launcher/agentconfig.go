package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

/* ───────── Agent 配置 ───────── */

const (
	agentProviderGateway = "magpie"
	agentDefaultBaseURL  = "http://127.0.0.1:3425/v1"
	agentAutoModel       = "auto/auto"
	agentThinkingAuto    = "auto"
)

var agentThinkingLevels = []string{"off", "minimal", "low", "medium", "high", "xhigh", "max"}

type agentConfig struct {
	Provider       string `json:"provider"` // magpie | custom
	Model          string `json:"model"`
	AutoModel      bool   `json:"autoModel"`      // 让 Agent 自行选择模型
	Thinking       string `json:"thinking"`       // off..max | auto
	BaseURL        string `json:"baseUrl"`
	APIKeyRef      string `json:"apiKeyRef"`      // Keeper 条目名；空则用默认本地 key
	MaxTokens      int    `json:"maxTokens"`
	AutoCompaction bool   `json:"autoCompaction"`
	AutoRetry      bool   `json:"autoRetry"`
	SteeringMode   string `json:"steeringMode"`   // all | one-at-a-time
	FollowUpMode   string `json:"followUpMode"`   // all | one-at-a-time
	UpdatedAt      string `json:"updatedAt"`
}

func defaultAgentConfig() agentConfig {
	return agentConfig{
		Provider:       agentProviderGateway,
		Model:          agentDefaultModel,
		Thinking:       "medium",
		BaseURL:        agentDefaultBaseURL,
		MaxTokens:      32768,
		AutoCompaction: true,
		AutoRetry:      true,
		SteeringMode:   "one-at-a-time",
		FollowUpMode:   "one-at-a-time",
	}
}

func (c agentConfig) normalized() agentConfig {
	d := defaultAgentConfig()
	if strings.TrimSpace(c.Provider) == "" {
		c.Provider = d.Provider
	}
	if strings.TrimSpace(c.Model) == "" {
		c.Model = d.Model
	}
	if c.Thinking == "" {
		c.Thinking = d.Thinking
	}
	if strings.TrimSpace(c.BaseURL) == "" {
		c.BaseURL = d.BaseURL
	}
	if c.MaxTokens <= 0 {
		c.MaxTokens = d.MaxTokens
	}
	if c.SteeringMode != "all" && c.SteeringMode != "one-at-a-time" {
		c.SteeringMode = d.SteeringMode
	}
	if c.FollowUpMode != "all" && c.FollowUpMode != "one-at-a-time" {
		c.FollowUpMode = d.FollowUpMode
	}
	c.BaseURL = strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if !strings.HasSuffix(c.BaseURL, "/v1") && !strings.Contains(c.BaseURL, "/v1/") {
		c.BaseURL += "/v1"
	}
	return c
}

// effectiveModel returns the model id the runtime should use.
func (c agentConfig) effectiveModel() string {
	if c.AutoModel {
		return agentAutoModel
	}
	return c.Model
}

func (c agentConfig) effectiveThinking() string {
	if c.Thinking == agentThinkingAuto || c.Thinking == "" {
		return "medium"
	}
	return c.Thinking
}

func agentConfigPath() string {
	return filepath.Join(agentConfigDir(), "config.json")
}

func loadAgentConfig() agentConfig {
	c := defaultAgentConfig()
	if b, err := os.ReadFile(agentConfigPath()); err == nil {
		var f agentConfig
		if json.Unmarshal(b, &f) == nil {
			c = f
		}
	}
	return c.normalized()
}

func saveAgentConfig(c agentConfig) error {
	c = c.normalized()
	c.UpdatedAt = time.Now().Format(time.RFC3339)
	if err := os.MkdirAll(agentConfigDir(), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(agentConfigPath(), b, 0o600)
}

/* ───────── 模型清单 ───────── */

type agentModelInfo struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Provider      string   `json:"provider,omitempty"`
	ContextWindow int      `json:"contextWindow,omitempty"`
	MaxTokens     int      `json:"maxTokens,omitempty"`
	Reasoning     bool     `json:"reasoning"`
	Levels        []string `json:"levels,omitempty"`
	Tools         bool     `json:"tools"`
	Source        string   `json:"source"`
}

type agentModelsResult struct {
	OK      bool             `json:"ok"`
	Error   string           `json:"error,omitempty"`
	BaseURL string           `json:"baseUrl"`
	Models  []agentModelInfo `json:"models"`
	Count   int              `json:"count"`
	Elapsed string           `json:"elapsed,omitempty"`
}

// fetchAgentModels lists models from an OpenAI-compatible /models endpoint.
func fetchAgentModels(baseURL, apiKey string) agentModelsResult {
	start := time.Now()
	res := agentModelsResult{BaseURL: baseURL}
	if baseURL == "" {
		baseURL = agentDefaultBaseURL
		res.BaseURL = baseURL
	}
	req, err := http.NewRequest("GET", strings.TrimRight(baseURL, "/")+"/models", nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != 200 {
		res.Error = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body[:minInt(len(body), 300)])))
		return res
	}
	var payload struct {
		Data []struct {
			ID            string `json:"id"`
			Name          string `json:"name"`
			DisplayName   string `json:"display_name"`
			ContextWindow int    `json:"context_window"`
			ContextLength int    `json:"context_length"`
			MaxInput      int    `json:"max_input_tokens"`
			MaxOutput     int    `json:"max_output_tokens"`
			Reasoning     bool   `json:"reasoning"`
			ToolCall      bool   `json:"tool_call"`
			Levels        []struct {
				Effort string `json:"effort"`
			} `json:"supported_reasoning_levels"`
			LevelsFlat []string `json:"reasoning_levels"`
			OwnedBy     string   `json:"owned_by"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		res.Error = "解析模型列表失败：" + err.Error()
		return res
	}
	for _, m := range payload.Data {
		info := agentModelInfo{
			ID:        m.ID,
			Name:      firstNonEmpty(m.DisplayName, m.Name, m.ID),
			Reasoning: m.Reasoning,
			Tools:     m.ToolCall,
			Source:    "gateway",
		}
		info.ContextWindow = firstNonZero(m.ContextWindow, m.ContextLength, m.MaxInput)
		info.MaxTokens = m.MaxOutput
		for _, l := range m.Levels {
			if l.Effort != "" {
				info.Levels = append(info.Levels, l.Effort)
			}
		}
		if len(info.Levels) == 0 {
			info.Levels = append(info.Levels, m.LevelsFlat...)
		}
		res.Models = append(res.Models, info)
	}
	sort.Slice(res.Models, func(i, j int) bool { return res.Models[i].ID < res.Models[j].ID })
	res.OK = true
	res.Count = len(res.Models)
	res.Elapsed = time.Since(start).Round(time.Millisecond).String()
	return res
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func firstNonZero(vals ...int) int {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

/* ───────── Keeper（DPAPI 凭据管家） ───────── */

var (
	crypt32DLL          = syscall.NewLazyDLL("crypt32.dll")
	pCryptProtectData   = crypt32DLL.NewProc("CryptProtectData")
	pCryptUnprotectData = crypt32DLL.NewProc("CryptUnprotectData")
	pLocalFree          = kernel32.NewProc("LocalFree")
)

type dpapiBlob struct {
	cbData uint32
	pbData *byte
}

const dpapiEntropy = "ARTX-Launcher/agent-keeper/v1"

func dpapiProtect(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("空值不加密")
	}
	in := dpapiBlob{cbData: uint32(len(plain)), pbData: &plain[0]}
	ent := []byte(dpapiEntropy)
	entBlob := dpapiBlob{cbData: uint32(len(ent)), pbData: &ent[0]}
	var out dpapiBlob
	r, _, _ := pCryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)), 0,
		uintptr(unsafe.Pointer(&entBlob)), 0, 0, 0,
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return nil, errors.New("CryptProtectData 失败")
	}
	defer pLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	buf := make([]byte, out.cbData)
	copy(buf, unsafe.Slice(out.pbData, out.cbData))
	return buf, nil
}

func dpapiUnprotect(cipher []byte) ([]byte, error) {
	if len(cipher) == 0 {
		return nil, errors.New("空密文")
	}
	in := dpapiBlob{cbData: uint32(len(cipher)), pbData: &cipher[0]}
	ent := []byte(dpapiEntropy)
	entBlob := dpapiBlob{cbData: uint32(len(ent)), pbData: &ent[0]}
	var out dpapiBlob
	r, _, _ := pCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&in)), 0,
		uintptr(unsafe.Pointer(&entBlob)), 0, 0, 0,
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return nil, errors.New("CryptUnprotectData 失败（密文属于其他用户或已损坏）")
	}
	defer pLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	buf := make([]byte, out.cbData)
	copy(buf, unsafe.Slice(out.pbData, out.cbData))
	return buf, nil
}

type keeperEntry struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"` // api-key | token | password | note
	Note      string `json:"note,omitempty"`
	Masked    string `json:"masked"`
	Cipher    string `json:"cipher"` // base64(DPAPI)
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
	Bytes     int    `json:"bytes"`
}

type keeperFile struct {
	Version int            `json:"version"`
	Entries []keeperEntry  `json:"entries"`
}

type keeper struct {
	mu sync.Mutex
}

func newKeeper() *keeper { return &keeper{} }

func keeperPath() string {
	return filepath.Join(agentConfigDir(), "keeper.json")
}

func maskSecret(s string) string {
	r := []rune(s)
	switch {
	case len(r) == 0:
		return ""
	case len(r) <= 8:
		return strings.Repeat("*", len(r))
	default:
		return string(r[:4]) + strings.Repeat("*", minInt(len(r)-8, 12)) + string(r[len(r)-4:])
	}
}

func (k *keeper) load() keeperFile {
	f := keeperFile{Version: 1}
	if b, err := os.ReadFile(keeperPath()); err == nil {
		_ = json.Unmarshal(b, &f)
	}
	return f
}

func (k *keeper) save(f keeperFile) error {
	if err := os.MkdirAll(agentConfigDir(), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(keeperPath(), b, 0o600)
}

// List returns entries without plaintext.
func (k *keeper) List() []keeperEntry {
	k.mu.Lock()
	defer k.mu.Unlock()
	f := k.load()
	out := make([]keeperEntry, 0, len(f.Entries))
	for _, e := range f.Entries {
		e.Cipher = ""
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (k *keeper) Set(name, kind, value, note string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("名称不能为空")
	}
	if strings.ContainsRune(name, 47) || strings.ContainsRune(name, 92) { // / 与 \
		return errors.New("名称不能包含路径分隔符")
	}
	if value == "" {
		return errors.New("值不能为空")
	}
	if kind == "" {
		kind = "api-key"
	}
	cipher, err := dpapiProtect([]byte(value))
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	f := k.load()
	now := time.Now().Format(time.RFC3339)
	entry := keeperEntry{
		Name: name, Kind: kind, Note: note, Masked: maskSecret(value),
		Cipher: base64.StdEncoding.EncodeToString(cipher), UpdatedAt: now,
		Bytes: len(value),
	}
	replaced := false
	for i := range f.Entries {
		if strings.EqualFold(f.Entries[i].Name, name) {
			entry.CreatedAt = f.Entries[i].CreatedAt
			f.Entries[i] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		entry.CreatedAt = now
		f.Entries = append(f.Entries, entry)
	}
	return k.save(f)
}

func (k *keeper) Delete(name string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	f := k.load()
	out := f.Entries[:0]
	found := false
	for _, e := range f.Entries {
		if strings.EqualFold(e.Name, name) {
			found = true
			continue
		}
		out = append(out, e)
	}
	if !found {
		return fmt.Errorf("没有名为 %s 的条目", name)
	}
	f.Entries = out
	return k.save(f)
}

// Reveal returns the plaintext of one entry (operator-confirmed in the UI).
func (k *keeper) Reveal(name string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	f := k.load()
	for _, e := range f.Entries {
		if strings.EqualFold(e.Name, name) {
			raw, err := base64.StdEncoding.DecodeString(e.Cipher)
			if err != nil {
				return "", err
			}
			plain, err := dpapiUnprotect(raw)
			if err != nil {
				return "", err
			}
			return string(plain), nil
		}
	}
	return "", fmt.Errorf("没有名为 %s 的条目", name)
}

func (k *keeper) Has(name string) bool {
	if name == "" {
		return false
	}
	for _, e := range k.List() {
		if strings.EqualFold(e.Name, name) {
			return true
		}
	}
	return false
}

/* ───────── Agent 自配置请求队列 ───────── */

type agentRequest struct {
	ID       string `json:"id"`
	Action   string `json:"action"` // set_model | set_thinking | set_auto_compaction | set_auto_retry | get_config
	Provider string `json:"provider,omitempty"`
	Model    string `json:"model,omitempty"`
	Level    string `json:"level,omitempty"`
	Enabled  *bool  `json:"enabled,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type agentRequestFile struct {
	Requests []agentRequest `json:"requests"`
}

type agentResponse struct {
	ID      string       `json:"id"`
	OK      bool         `json:"ok"`
	Error   string       `json:"error,omitempty"`
	Applied string       `json:"applied,omitempty"`
	Config  *agentConfig `json:"config,omitempty"`
	At      string       `json:"at"`
}

type agentResponseFile struct {
	Responses []agentResponse `json:"responses"`
}

func requestsPath() string  { return filepath.Join(agentConfigDir(), "requests.json") }
func responsesPath() string { return filepath.Join(agentConfigDir(), "responses.json") }

func newRequestID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return hex.EncodeToString([]byte(time.Now().Format("150405")))
	}
	return hex.EncodeToString(b[:])
}

func readRequests() agentRequestFile {
	var f agentRequestFile
	if b, err := os.ReadFile(requestsPath()); err == nil {
		_ = json.Unmarshal(b, &f)
	}
	return f
}

func writeResponses(rs []agentResponse) {
	f := agentResponseFile{Responses: rs}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(agentConfigDir(), 0o755)
	_ = os.WriteFile(responsesPath(), b, 0o600)
}

var emptyRequestsJSON = []byte(`{"requests":[]}`)

func clearRequests() {
	_ = os.WriteFile(requestsPath(), emptyRequestsJSON, 0o600)
}

func readResponses() agentResponseFile {
	var f agentResponseFile
	if b, err := os.ReadFile(responsesPath()); err == nil {
		_ = json.Unmarshal(b, &f)
	}
	return f
}
