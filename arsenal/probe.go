package arsenal

// The machine-runnable half of a chain step: a request chain_run can send, the
// conditions that settle it, and the values a later step needs. A step without
// a probe is a judgement call; this file never guesses one.

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Multipart is a file part for an upload probe: one field, one filename, one
// body. Enough to test an extension filter without a real file on disk.
type Multipart struct {
	Field       string `json:"field"`
	Filename    string `json:"filename"`
	Content     string `json:"content"`
	ContentType string `json:"content_type,omitempty"`
}

// BasicAuth is a credential pair for a probe; the executor turns it into the
// Authorization header after the variables are filled, so a password can come
// from vars and never has to be base64-encoded by hand.
type BasicAuth struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

// Probe is the executable form of one step. Every Expect* field must hold for
// the step to pass; Extract turns one regex capture of the body into a variable
// the following steps can use.
type Probe struct {
	// Protocol selects the executor: "" / "http" (the default request above),
	// "redis" (RESP commands over TCP), "mysql" (a real driver query),
	// "ssrf" (an HTTP endpoint that fetches a URL we choose), one of the
	// local executors "command", "artifact" and "browser", or "tool" (an
	// ARTEX domain tool invoked by name).
	Protocol       string            `json:"protocol,omitempty"`
	Method         string            `json:"method,omitempty"`
	Path           string            `json:"path,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Body           string            `json:"body,omitempty"`
	Form           map[string]string `json:"form,omitempty"`
	Multipart      *Multipart        `json:"multipart,omitempty"`
	BasicAuth      *BasicAuth        `json:"basic_auth,omitempty"`
	ExpectStatus   []int             `json:"expect_status,omitempty"`
	ExpectContains []string          `json:"expect_contains,omitempty"`
	ExpectAbsent   []string          `json:"expect_absent,omitempty"`
	ExpectRegex    string            `json:"expect_regex,omitempty"`
	Extract        map[string]string `json:"extract,omitempty"`

	// Non-HTTP fields. Address overrides the target (host:port); DefaultPort is
	// appended when neither address nor target carries a port. User/Password and
	// Query are for mysql; Commands are RESP command lines for redis.
	Address     string   `json:"address,omitempty"`
	DefaultPort int      `json:"default_port,omitempty"`
	User        string   `json:"user,omitempty"`
	Password    string   `json:"password,omitempty"`
	Query       string   `json:"query,omitempty"`
	Commands    []string `json:"commands,omitempty"`

	// Local executor fields. Command is a registered program name; Args are
	// passed literally. Generator names a registered artifact generator; Script
	// is a browser test script.
	Command   string   `json:"command,omitempty"`
	Args      []string `json:"args,omitempty"`
	Generator string   `json:"generator,omitempty"`
	Script    string   `json:"script,omitempty"`

	// Tool executor fields. Tool names a registered ARTEX domain tool (for
	// example param_discover or jwt_forge); ToolInput is its JSON input object.
	// Placeholders in every string value are expanded from target and vars.
	Tool      string         `json:"tool,omitempty"`
	ToolInput map[string]any `json:"tool_input,omitempty"`

	// SSRF fields. SSRFMode is "ports" (map loopback ports) or "url" (fetch one
	// chosen URL, e.g. gopher). SSRFParam is the query parameter name (default
	// "url"); SSRFPorts are the loopback ports to compare; SSRFURL is the URL to
	// fetch in "url" mode.
	SSRFMode  string `json:"ssrf_mode,omitempty"`
	SSRFParam string `json:"ssrf_param,omitempty"`
	SSRFPorts []int  `json:"ssrf_ports,omitempty"`
	SSRFURL   string `json:"ssrf_url,omitempty"`
}

// probeMethods is the closed set a probe may use. Anything else is a typo in
// the pack, not a request worth sending.
var probeMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true,
}

// normalize fills defaults and checks the entry is complete enough to run.
func (p *Probe) normalize() error {
	if p == nil {
		return nil
	}
	p.Protocol = strings.ToLower(strings.TrimSpace(p.Protocol))
	if p.Protocol == "" {
		p.Protocol = "http"
	}
	switch p.Protocol {
	case "http":
		return p.normalizeHTTP()
	case "redis":
		if p.DefaultPort == 0 {
			p.DefaultPort = 6379
		}
		if len(p.Commands) == 0 {
			return fmt.Errorf("redis probe needs at least one command")
		}
		return p.normalizeExpectations()
	case "mysql":
		if p.DefaultPort == 0 {
			p.DefaultPort = 3306
		}
		if strings.TrimSpace(p.Query) == "" {
			return fmt.Errorf("mysql probe needs a query")
		}
		if strings.TrimSpace(p.User) == "" && (p.BasicAuth == nil || strings.TrimSpace(p.BasicAuth.User) == "") {
			return fmt.Errorf("mysql probe needs a user (user or basic_auth.user)")
		}
		return p.normalizeExpectations()
	case "command":
		if strings.TrimSpace(p.Command) == "" {
			return fmt.Errorf("command probe needs a command")
		}
		return p.normalizeExpectations()
	case "artifact":
		if strings.TrimSpace(p.Generator) == "" {
			return fmt.Errorf("artifact probe needs a generator")
		}
		return p.normalizeExpectations()
	case "browser":
		if strings.TrimSpace(p.Script) == "" {
			return fmt.Errorf("browser probe needs a script")
		}
		return p.normalizeExpectations()
	case "tool":
		if strings.TrimSpace(p.Tool) == "" {
			return fmt.Errorf("tool probe needs a tool name")
		}
		return p.normalizeExpectations()
	case "ssrf":
		if strings.TrimSpace(p.Path) == "" {
			return fmt.Errorf("ssrf probe needs the endpoint path")
		}
		p.Method = strings.ToUpper(strings.TrimSpace(p.Method))
		if p.Method == "" {
			p.Method = "GET"
		}
		if !probeMethods[p.Method] {
			return fmt.Errorf("probe method %q is not one of GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS", p.Method)
		}
		p.SSRFMode = strings.ToLower(strings.TrimSpace(p.SSRFMode))
		if p.SSRFMode == "" {
			if len(p.SSRFPorts) > 0 {
				p.SSRFMode = "ports"
			} else {
				p.SSRFMode = "url"
			}
		}
		if p.SSRFMode != "ports" && p.SSRFMode != "url" {
			return fmt.Errorf("ssrf_mode must be ports or url")
		}
		if p.SSRFMode == "ports" && len(p.SSRFPorts) == 0 {
			return fmt.Errorf("ssrf ports mode needs ssrf_ports")
		}
		if p.SSRFMode == "url" && strings.TrimSpace(p.SSRFURL) == "" {
			return fmt.Errorf("ssrf url mode needs ssrf_url")
		}
		if strings.TrimSpace(p.SSRFParam) == "" {
			p.SSRFParam = "url"
		}
		return p.normalizeExpectations()
	default:
		return fmt.Errorf("probe protocol %q is not one of http/redis/mysql/ssrf/command/artifact/browser/tool", p.Protocol)
	}
}

func (p *Probe) normalizeHTTP() error {
	p.Method = strings.ToUpper(strings.TrimSpace(p.Method))
	if p.Method == "" {
		p.Method = "GET"
	}
	if !probeMethods[p.Method] {
		return fmt.Errorf("probe method %q is not one of GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS", p.Method)
	}
	if strings.TrimSpace(p.Path) == "" {
		return fmt.Errorf("probe path is empty")
	}
	if err := p.normalizeExpectations(); err != nil {
		return err
	}
	if p.Multipart != nil {
		if strings.TrimSpace(p.Multipart.Field) == "" || strings.TrimSpace(p.Multipart.Filename) == "" {
			return fmt.Errorf("probe multipart needs a field and a filename")
		}
	}
	if p.BasicAuth != nil && strings.TrimSpace(p.BasicAuth.User) == "" {
		return fmt.Errorf("probe basic_auth needs a user")
	}
	return nil
}

func (p *Probe) normalizeExpectations() error {
	for _, code := range p.ExpectStatus {
		if code < 100 || code > 599 {
			return fmt.Errorf("probe expect_status %d is not an HTTP status", code)
		}
	}
	if p.ExpectRegex != "" {
		if _, err := regexp.Compile(p.ExpectRegex); err != nil {
			return fmt.Errorf("probe expect_regex: %w", err)
		}
	}
	for name, expr := range p.Extract {
		re, err := regexp.Compile(expr)
		if err != nil {
			return fmt.Errorf("probe extract %s: %w", name, err)
		}
		if re.NumSubexp() < 1 {
			return fmt.Errorf("probe extract %s needs one capture group", name)
		}
	}
	return nil
}

// ProtocolName is the normalized executor this probe uses.
func (p Probe) ProtocolName() string {
	switch strings.ToLower(strings.TrimSpace(p.Protocol)) {
	case "", "http":
		return "http"
	default:
		return strings.ToLower(strings.TrimSpace(p.Protocol))
	}
}

// MethodName is the method the executor sends (or the protocol label a
// non-HTTP probe shows in a dry-run).
func (p Probe) MethodName() string {
	switch p.ProtocolName() {
	case "redis":
		return "REDIS"
	case "mysql":
		return "MYSQL"
	case "command":
		return "COMMAND"
	case "artifact":
		return "ARTIFACT"
	case "browser":
		return "BROWSER"
	case "tool":
		return "TOOL"
	case "ssrf":
		if strings.TrimSpace(p.Method) == "" {
			return "GET"
		}
		return strings.ToUpper(strings.TrimSpace(p.Method))
	}
	if strings.TrimSpace(p.Method) == "" {
		return "GET"
	}
	return strings.ToUpper(strings.TrimSpace(p.Method))
}

// RequestURL resolves a probe path against the target. An absolute path is an
// explicit override; everything else is appended to the target as a base URL.
func (p Probe) RequestURL(target string) (string, error) {
	path := strings.TrimSpace(p.Path)
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path, nil
	}
	base := strings.TrimSpace(target)
	if base == "" {
		return "", fmt.Errorf("target is required")
	}
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("target %q is not a URL or host", target)
	}
	if path == "" {
		return u.String(), nil
	}
	if i := strings.Index(path, "?"); i >= 0 {
		u.RawQuery = path[i+1:]
		path = path[:i]
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	return u.String(), nil
}

// ProbeInputs is every string of a probe a variable can appear in, in a stable
// order, for the missing-placeholder check.
func (p Probe) ProbeInputs() []string {
	out := []string{p.Path, p.Body, p.Address, p.User, p.Password, p.Query, p.SSRFURL, p.Command, p.Generator, p.Script, p.Tool}
	out = append(out, p.Commands...)
	out = append(out, p.Args...)
	out = append(out, toolInputStrings(p.ToolInput)...)
	for _, k := range sortedKeys(p.Headers) {
		out = append(out, p.Headers[k])
	}
	for _, k := range sortedKeys(p.Form) {
		out = append(out, p.Form[k])
	}
	if p.Multipart != nil {
		out = append(out, p.Multipart.Filename, p.Multipart.Content, p.Multipart.ContentType)
	}
	if p.BasicAuth != nil {
		out = append(out, p.BasicAuth.User, p.BasicAuth.Password)
	}
	return out
}

// TCPAddress resolves the host:port a redis/mysql probe dials. target may be a
// bare host, host:port, or an http(s) URL; Address overrides it outright.
func (p Probe) TCPAddress(target string) (string, error) {
	addr := strings.TrimSpace(p.Address)
	if addr == "" {
		base := strings.TrimSpace(target)
		if base == "" {
			return "", fmt.Errorf("target is required")
		}
		if strings.Contains(base, "://") {
			u, err := url.Parse(base)
			if err != nil || u.Host == "" {
				return "", fmt.Errorf("target %q is not a URL or host", target)
			}
			addr = u.Host
		} else {
			addr = base
		}
	}
	if !strings.Contains(addr, ":") {
		port := p.DefaultPort
		if port <= 0 {
			port = 6379
		}
		addr = fmt.Sprintf("%s:%d", addr, port)
	}
	return addr, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// toolInputStrings walks a tool input object so ProbeMissing can see every
// {{VAR}} a tool step carries, not only a top-level string. The depth guard
// keeps a malformed in-memory value from turning validation into a walk loop;
// JSON-decoded inputs cannot contain cycles.
func toolInputStrings(v any) []string {
	var out []string
	var walk func(any, int)
	walk = func(cur any, depth int) {
		if depth > 8 || cur == nil {
			return
		}
		switch x := cur.(type) {
		case string:
			out = append(out, x)
		case []string:
			out = append(out, x...)
		case []any:
			for _, item := range x {
				walk(item, depth+1)
			}
		case map[string]string:
			for _, key := range sortedKeys(x) {
				out = append(out, x[key])
			}
		case map[string]any:
			for _, key := range sortedKeys(x) {
				walk(x[key], depth+1)
			}
		}
	}
	walk(v, 0)
	return out
}

// ProbeMissing is the placeholders a probe still needs after target and vars
// have been applied.
func (p Probe) ProbeMissing(target string, vars map[string]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range p.ProbeInputs() {
		s = ApplyVars(Expand(s, target), vars)
		for _, name := range Placeholders(s) {
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}

// ApplyVars replaces {{NAME}} for every variable in vars. Names are matched
// case-sensitively: {{USER}} and {{user}} are different values in the pack.
func ApplyVars(s string, vars map[string]string) string {
	if len(vars) == 0 || !strings.Contains(s, "{{") {
		return s
	}
	for k, v := range vars {
		if k == "" {
			continue
		}
		s = strings.ReplaceAll(s, "{{"+k+"}}", v)
	}
	return s
}

// Verdict is what one probe concluded: whether every condition held, and one
// line per condition so the transcript shows WHY, not just failed.
type Verdict struct {
	OK     bool     `json:"ok"`
	Checks []string `json:"checks"`
}

// Judge applies the probe's expectations to a response.
func (p Probe) Judge(status int, body string) Verdict {
	v := Verdict{OK: true}
	add := func(ok bool, pass, fail string) {
		if ok {
			v.Checks = append(v.Checks, pass)
		} else {
			v.OK = false
			v.Checks = append(v.Checks, fail)
		}
	}
	switch p.ProtocolName() {
	case "redis", "mysql", "command", "artifact", "browser", "tool":
		// Non-HTTP protocols have no status line; expectations are text-only.
	default:
		if len(p.ExpectStatus) > 0 {
			add(intIn(status, p.ExpectStatus), "status "+strconv.Itoa(status)+" is expected", "status "+strconv.Itoa(status)+" is not one of "+statusList(p.ExpectStatus))
		} else {
			add(status >= 200 && status < 400, "status "+strconv.Itoa(status)+" is 2xx/3xx", "status "+strconv.Itoa(status)+" is not 2xx/3xx")
		}
	}
	lower := strings.ToLower(body)
	for _, want := range p.ExpectContains {
		add(strings.Contains(lower, strings.ToLower(want)), "body contains "+strconv.Quote(want), "body does not contain "+strconv.Quote(want))
	}
	for _, bad := range p.ExpectAbsent {
		add(!strings.Contains(lower, strings.ToLower(bad)), "body does not contain "+strconv.Quote(bad), "body contains "+strconv.Quote(bad))
	}
	if p.ExpectRegex != "" {
		re, err := regexp.Compile(p.ExpectRegex)
		switch {
		case err != nil:
			add(false, "", "expect_regex does not compile: "+err.Error())
		case re.MatchString(body):
			v.Checks = append(v.Checks, "body matches /"+p.ExpectRegex+"/")
		default:
			v.OK = false
			v.Checks = append(v.Checks, "body does not match /"+p.ExpectRegex+"/")
		}
	}
	if len(v.Checks) == 0 {
		v.Checks = append(v.Checks, "no expectation declared; status only")
	}
	return v
}

// ExtractVars pulls the named captures out of a successful response. A missing
// match is not an error: the chain keeps the variable absent, and the next
// probe that needs it says so in missing.
func (p Probe) ExtractVars(body string) map[string]string {
	if len(p.Extract) == 0 {
		return nil
	}
	out := map[string]string{}
	for name, expr := range p.Extract {
		re, err := regexp.Compile(expr)
		if err != nil {
			continue
		}
		m := re.FindStringSubmatch(body)
		if len(m) < 2 {
			continue
		}
		for _, g := range m[1:] {
			if g != "" {
				out[name] = g
				break
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func intIn(v int, list []int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func statusList(list []int) string {
	parts := make([]string, len(list))
	for i, v := range list {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, "/")
}
