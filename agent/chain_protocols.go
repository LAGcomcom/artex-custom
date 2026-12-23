package agent

// Protocol executors for chain_run: the parts of a getshell chain that are not
// HTTP. Redis speaks RESP over a gated TCP connection, MySQL uses the real
// driver (so auth plugins, TLS negotiation and result sets are the server's own),
// and SSRF routes the chosen URL through the vulnerable parameter.

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/arsenal"
	"github.com/Autumn-27/artex/intercept"
	mysql "github.com/go-sql-driver/mysql"
)

type chainProtocolResult struct {
	Status     int
	Body       string
	DurationMS int64
	ExtraVars  map[string]string
}

var crlf = string([]byte{13, 10})

func (t *ToolSet) chainProtocolProbe(ctx context.Context, p arsenal.Probe, target string, vars map[string]string, timeout time.Duration, maxBody int64, follow bool) (*chainProtocolResult, error) {
	switch p.ProtocolName() {
	case "redis":
		return runRedisProbe(ctx, p, target, vars, timeout, maxBody)
	case "mysql":
		return runMySQLProbe(ctx, p, target, vars, timeout)
	case "command":
		return runCommandProbe(ctx, p, target, vars, timeout)
	case "artifact":
		return runArtifactProbe(ctx, p, target, vars, timeout)
	case "browser":
		return runBrowserProbe(ctx, p, target, vars, timeout)
	case "tool":
		return t.runToolProbe(ctx, p, target, vars, timeout)
	case "ssrf":
		return t.runSSRFProbe(ctx, p, target, vars, timeout, maxBody, follow)
	default:
		return nil, fmt.Errorf("unsupported probe protocol %q", p.ProtocolName())
	}
}

func chainDial(ctx context.Context, address string) (net.Conn, error) {
	_, scoped := intercept.TargetScopeFromContext(ctx)
	return intercept.PinnedDialer("chain_run", scoped)(ctx, "tcp", address)
}

// runRedisProbe sends command lines as RESP arrays on one connection. It reads
// every reply, so a later CONFIG/GET sees the state an earlier SET left.
func runRedisProbe(ctx context.Context, p arsenal.Probe, target string, vars map[string]string, timeout time.Duration, maxBody int64) (*chainProtocolResult, error) {
	address := arsenal.ApplyVars(arsenal.Expand(p.Address, target), vars)
	if strings.TrimSpace(address) == "" {
		var err error
		address, err = p.TCPAddress(target)
		if err != nil {
			return nil, err
		}
	}
	conn, err := chainDial(ctx, address)
	if err != nil {
		return nil, fmt.Errorf("redis dial %s: %w", address, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	start := time.Now()

	var out strings.Builder
	extra := map[string]string{}
	br := bufio.NewReader(conn)
	for _, line := range p.Commands {
		line = arsenal.ApplyVars(arsenal.Expand(line, target), vars)
		args := redisCommandArgs(line)
		if len(args) == 0 {
			continue
		}
		if err := writeRESP(conn, args); err != nil {
			return nil, fmt.Errorf("redis send %q: %w", line, err)
		}
		reply, err := readRESP(br, 0)
		if err != nil {
			return nil, fmt.Errorf("redis reply to %q: %w", line, err)
		}
		fmt.Fprintf(&out, "> %s", line)
		fmt.Fprintln(&out, reply)
		// CONFIG GET answers are evidence the next step can act on: remember the
		// directory and dump name the server itself reported, under their own names
		// (REDIS_DIR / REDIS_DB_FILE) so a human still chooses WRITE_DIR.
		if name, ok := redisConfigVar(args); ok {
			if value := respArrayValue(reply); value != "" {
				extra[name] = value
			}
		}
		if out.Len() > 1<<20 {
			break
		}
	}
	body := out.String()
	if len(body) > int(maxBody) {
		body = body[:maxBody]
	}
	return &chainProtocolResult{Status: 0, Body: body, DurationMS: time.Since(start).Milliseconds(), ExtraVars: extra}, nil
}

// redisConfigVar names the chain variable a CONFIG GET reply fills. Only the two
// keys a getshell needs are mapped; anything else stays plain transcript text.
func redisConfigVar(args []string) (string, bool) {
	if len(args) < 3 || !strings.EqualFold(args[0], "CONFIG") || !strings.EqualFold(args[1], "GET") {
		return "", false
	}
	switch strings.ToLower(args[2]) {
	case "dir":
		return "REDIS_DIR", true
	case "dbfilename":
		return "REDIS_DB_FILE", true
	}
	return "", false
}

// respArrayValue is the second line of a joined array reply: CONFIG GET renders
// as "dir" CRLF "/var/lib/redis", and the value is what the next step needs.
func respArrayValue(reply string) string {
	parts := strings.Split(reply, crlf)
	if len(parts) < 2 {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

func writeRESP(w io.Writer, args []string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d%s", len(args), crlf)
	for _, a := range args {
		fmt.Fprintf(&b, "$%d%s%s%s", len(a), crlf, a, crlf)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// redisCommandArgs is a tiny shell-like splitter: quoted arguments keep spaces,
// everything else splits on whitespace. Enough for SET key "value with spaces".
func redisCommandArgs(line string) []string {
	var args []string
	var cur strings.Builder
	var quote rune
	escaped := false
	flush := func() {
		if cur.Len() > 0 {
			args = append(args, cur.String())
			cur.Reset()
		}
	}
	for _, r := range line {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == 92 && quote != 39 {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		switch r {
		case 39, 34:
			quote = r
		default:
			if unicode.IsSpace(r) {
				flush()
			} else {
				cur.WriteRune(r)
			}
		}
	}
	flush()
	return args
}

// Hard limits on one RESP reply. A hostile or broken Redis-compatible server can
// answer "$999999999" and make the client allocate a gigabyte before reading a
// byte; these bounds reject the length instead of trusting it.
const (
	respMaxBulkBytes     = 1 << 20  // 1 MiB per bulk string
	respMaxArrayElements = 1024     // elements per array reply
	respMaxTotalBytes    = 8 << 20  // everything one reply accumulates
	respMaxLineBytes     = 64 << 10 // a single \r\n-terminated control line
)

// readRESP parses one reply. Arrays are joined with newlines; bulk strings are
// returned as their bytes. depth and a running byte budget are capped so a
// hostile server cannot recurse forever or exhaust memory.
func readRESP(r *bufio.Reader, depth int) (string, error) {
	budget := respMaxTotalBytes
	return readRESPBounded(r, depth, &budget)
}

func readRESPBounded(r *bufio.Reader, depth int, budget *int) (string, error) {
	if depth > 3 {
		return "", fmt.Errorf("RESP nesting too deep")
	}
	line, err := r.ReadString(10)
	if err != nil {
		return "", err
	}
	if len(line) > respMaxLineBytes {
		return "", fmt.Errorf("RESP line exceeds %d bytes", respMaxLineBytes)
	}
	*budget -= len(line)
	if *budget < 0 {
		return "", fmt.Errorf("RESP reply exceeds %d bytes", respMaxTotalBytes)
	}
	line = strings.TrimRight(line, crlf)
	if line == "" {
		return "", nil
	}
	kind, rest := line[0], line[1:]
	switch kind {
	case '+', '-', ':':
		if kind == '-' {
			return "(error) " + rest, nil
		}
		return rest, nil
	case '$':
		n, err := strconv.Atoi(strings.TrimSpace(rest))
		if err != nil {
			return "", fmt.Errorf("bad bulk length %q", rest)
		}
		if n < 0 {
			return "(nil)", nil
		}
		if n > respMaxBulkBytes {
			return "", fmt.Errorf("RESP bulk length %d exceeds the %d byte limit", n, respMaxBulkBytes)
		}
		*budget -= n
		if *budget < 0 {
			return "", fmt.Errorf("RESP reply exceeds %d bytes", respMaxTotalBytes)
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(strings.TrimSpace(rest))
		if err != nil {
			return "", fmt.Errorf("bad array length %q", rest)
		}
		if n < 0 {
			return "(nil)", nil
		}
		if n > respMaxArrayElements {
			return "", fmt.Errorf("RESP array length %d exceeds the %d element limit", n, respMaxArrayElements)
		}
		parts := make([]string, 0, n)
		for i := 0; i < n; i++ {
			part, err := readRESPBounded(r, depth+1, budget)
			if err != nil {
				return "", err
			}
			parts = append(parts, part)
		}
		return strings.Join(parts, crlf), nil
	default:
		return line, nil
	}
}

// runMySQLProbe runs one query through the real driver. The driver's DialFunc is
// the same target gate HTTP tools use, so a database host still needs scope
// approval. Result sets are rendered as "column=value" lines and returned whole
// (bounded) so the model sees the actual version / secure_file_priv / datadir.
func runMySQLProbe(ctx context.Context, p arsenal.Probe, target string, vars map[string]string, timeout time.Duration) (*chainProtocolResult, error) {
	address, err := p.TCPAddress(target)
	if err != nil {
		return nil, err
	}
	user := p.User
	password := p.Password
	if p.BasicAuth != nil {
		user = p.BasicAuth.User
		password = p.BasicAuth.Password
	}
	user = arsenal.ApplyVars(arsenal.Expand(user, target), vars)
	password = arsenal.ApplyVars(arsenal.Expand(password, target), vars)
	query := arsenal.ApplyVars(arsenal.Expand(p.Query, target), vars)

	cfg := mysql.NewConfig()
	cfg.User = user
	cfg.Passwd = password
	cfg.Net = "tcp"
	cfg.Addr = address
	cfg.Timeout = timeout
	cfg.ReadTimeout = timeout
	cfg.WriteTimeout = timeout
	cfg.Params = map[string]string{"charset": "utf8mb4"}
	_, scoped := intercept.TargetScopeFromContext(ctx)
	cfg.DialFunc = intercept.PinnedDialer("chain_run", scoped)
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, fmt.Errorf("mysql config: %w", err)
	}
	db := sql.OpenDB(connector)
	defer db.Close()

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	var out strings.Builder
	fmt.Fprintf(&out, "query: %s", query)
	fmt.Fprintln(&out)
	if !mysqlResultQuery(query) {
		res, err := db.ExecContext(runCtx, query)
		if err != nil {
			return nil, fmt.Errorf("mysql exec: %w", err)
		}
		aff, _ := res.RowsAffected()
		fmt.Fprintf(&out, "rows_affected: %d", aff)
		fmt.Fprintln(&out)
		return &chainProtocolResult{Status: 0, Body: out.String(), DurationMS: time.Since(start).Milliseconds()}, nil
	}
	rows, err := db.QueryContext(runCtx, query)
	if err != nil {
		return nil, fmt.Errorf("mysql query: %w", err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, fmt.Errorf("mysql columns: %w", err)
	}
	fmt.Fprintf(&out, "columns: %s", strings.Join(cols, ", "))
	fmt.Fprintln(&out)
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, fmt.Errorf("mysql scan: %w", err)
		}
		parts := make([]string, 0, len(cols))
		for i, v := range vals {
			parts = append(parts, fmt.Sprintf("%s=%s", cols[i], formatSQLValue(v)))
		}
		fmt.Fprintln(&out, strings.Join(parts, " | "))
		if out.Len() > 1<<20 {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysql rows: %w", err)
	}
	body := out.String()
	if len(body) > 1<<20 {
		body = body[:1<<20]
	}
	// The query's own answers (version, secure_file_priv, datadir, plugin_dir) are
	// what the payload needs next; surface them as named vars so the model does not
	// re-read the transcript to copy a path.
	return &chainProtocolResult{Status: 0, Body: body, DurationMS: time.Since(start).Milliseconds(), ExtraVars: mysqlExtraVars(body)}, nil
}

// mysqlChainVar maps a result column to the chain variable it fills. The shelf's
// queries alias their columns exactly like this, so a probe teaches later steps
// where MySQL may write (SECURE_FILE_PRIV) and where it lives (MYSQL_DATADIR).
func mysqlChainVar(column string) string {
	c := strings.ToLower(strings.TrimSpace(column))
	c = strings.TrimPrefix(c, "@@")
	switch c {
	case "version":
		return "MYSQL_VERSION"
	case "secure_file_priv":
		return "SECURE_FILE_PRIV"
	case "datadir":
		return "MYSQL_DATADIR"
	case "basedir":
		return "MYSQL_BASEDIR"
	case "plugin_dir":
		return "MYSQL_PLUGIN_DIR"
	case "current_user", "user()", "user":
		return "MYSQL_USER"
	}
	return ""
}

// mysqlExtraVars reads the first data row of a rendered result set ("columns: a,
// b" then "a=1 | b=2") into named vars. Unmapped, empty and NULL values are
// dropped: a variable that fills a placeholder with "NULL" is worse than none.
func mysqlExtraVars(body string) map[string]string {
	var columns []string
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "columns:") {
			columns = columns[:0]
			for _, c := range strings.Split(strings.TrimPrefix(line, "columns:"), ",") {
				columns = append(columns, strings.TrimSpace(c))
			}
			continue
		}
		if len(columns) == 0 || !strings.Contains(line, "=") {
			continue
		}
		fields := strings.Split(line, " | ")
		if len(fields) != len(columns) {
			continue
		}
		out := map[string]string{}
		for i, field := range fields {
			name := mysqlChainVar(columns[i])
			if name == "" {
				continue
			}
			value := field
			if eq := strings.Index(value, "="); eq >= 0 {
				value = value[eq+1:]
			}
			value = strings.TrimSpace(value)
			if value == "" || strings.EqualFold(value, "NULL") {
				continue
			}
			if utf8.RuneCountInString(value) > 512 {
				value = string([]rune(value)[:512])
			}
			out[name] = value
		}
		if len(out) > 0 {
			return out
		}
		return nil
	}
	return nil
}

// mysqlResultQuery distinguishes statements that return a result set from
// statements that only change rows; SELECT ... INTO OUTFILE both reads and
// writes, so it must run exactly once through QueryContext.
func mysqlResultQuery(query string) bool {
	q := strings.ToUpper(strings.TrimSpace(query))
	for _, prefix := range []string{"SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "WITH"} {
		if strings.HasPrefix(q, prefix) {
			return true
		}
	}
	return false
}

func formatSQLValue(v any) string {
	switch x := v.(type) {
	case nil:
		return "NULL"
	case []byte:
		return string(x)
	case string:
		return x
	case time.Time:
		return x.Format(time.RFC3339)
	default:
		return fmt.Sprintf("%v", x)
	}
}

// runSSRFProbe does one of the two things a chain needs from an SSRF parameter:
// map loopback ports (compare each response with a closed-port baseline), or
// fetch one chosen URL (gopher included) and judge the text it returns.
func (t *ToolSet) runSSRFProbe(ctx context.Context, p arsenal.Probe, target string, vars map[string]string, timeout time.Duration, maxBody int64, follow bool) (*chainProtocolResult, error) {
	start := time.Now()
	if p.SSRFMode == "url" {
		inner := arsenal.ApplyVars(arsenal.Expand(p.SSRFURL, target), vars)
		status, body, _, err := t.ssrfFetchStatus(ctx, p, target, vars, inner, timeout, maxBody, follow)
		return &chainProtocolResult{Status: status, Body: body, DurationMS: time.Since(start).Milliseconds()}, err
	}

	baseURL := fmt.Sprintf("http://127.0.0.1:%d/", 1)
	baseStatus, baseBody, baseMS, baseErr := t.ssrfFetchStatus(ctx, p, target, vars, baseURL, timeout, maxBody, follow)
	var out strings.Builder
	fmt.Fprintf(&out, "baseline %s: status=%d bytes=%d ms=%d err=%v", baseURL, baseStatus, len(baseBody), baseMS, baseErr)
	fmt.Fprintln(&out)
	var open []int
	for _, port := range p.SSRFPorts {
		inner := fmt.Sprintf("http://127.0.0.1:%d/", port)
		status, body, ms, err := t.ssrfFetchStatus(ctx, p, target, vars, inner, timeout, maxBody, follow)
		diff := false
		if err == nil && baseErr == nil {
			diff = status != baseStatus || absInt(len(body)-len(baseBody)) > 64 || ms > baseMS+300
		} else if err == nil && baseErr != nil {
			diff = true
		}
		if diff {
			open = append(open, port)
		}
		fmt.Fprintf(&out, "port %d: status=%d bytes=%d ms=%d open=%t err=%v", port, status, len(body), ms, diff, err)
		fmt.Fprintln(&out)
	}
	body := out.String()
	extra := map[string]string{}
	if len(open) > 0 {
		extra["SSRF_PORT"] = strconv.Itoa(open[0])
	}
	// 200 here means "the port-mapping request itself was sent"; the verdict is
	// the open=true line, not an HTTP status from the vulnerable app.
	return &chainProtocolResult{Status: 200, Body: body, DurationMS: time.Since(start).Milliseconds(), ExtraVars: extra}, nil
}

func (t *ToolSet) ssrfFetchStatus(ctx context.Context, p arsenal.Probe, target string, vars map[string]string, inner string, timeout time.Duration, maxBody int64, follow bool) (int, string, int64, error) {
	rawPath := arsenal.ApplyVars(arsenal.Expand(p.Path, target), vars)
	pp := p
	pp.Path = rawPath
	ustr, err := pp.RequestURL(target)
	if err != nil {
		return 0, "", 0, err
	}
	u, err := url.Parse(ustr)
	if err != nil {
		return 0, "", 0, err
	}
	q := u.Query()
	q.Set(p.SSRFParam, inner)
	u.RawQuery = q.Encode()
	resp, err := t.executeWebRequest(ctx, "chain_run", webRequestSpec{
		URL: u.String(), Method: p.MethodName(), Timeout: timeout, MaxBody: maxBody, FollowRedirects: follow,
	})
	if err != nil {
		return 0, "", 0, err
	}
	return resp.Status, resp.Body, resp.DurationMS, nil
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
