package agent

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func readRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString(10)
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, crlf)
	if line == "" || line[0] != '*' {
		return nil, fmt.Errorf("not an array: %q", line)
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		head, err := r.ReadString(10)
		if err != nil {
			return nil, err
		}
		head = strings.TrimRight(head, crlf)
		if len(head) == 0 || head[0] != '$' {
			return nil, fmt.Errorf("not a bulk string: %q", head)
		}
		size, _ := strconv.Atoi(head[1:])
		buf := make([]byte, size+2)
		if _, err := r.Read(buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:size]))
	}
	return args, nil
}

func writeBulk(w *bufio.Writer, s string) {
	fmt.Fprintf(w, "$%d%s%s%s", len(s), crlf, s, crlf)
}

// A real Redis command sequence goes over TCP: PING then CONFIG GET. The third
// step needs operator-supplied write paths, so the chain stops there in blocked
// state with two successful probes recorded.
func TestChainRunRedisProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				bw := bufio.NewWriter(conn)
				defer bw.Flush()
				for {
					args, err := readRESPCommand(br)
					if err != nil {
						return
					}
					switch strings.ToUpper(args[0]) {
					case "PING":
						fmt.Fprint(bw, "+PONG"+crlf)
					case "CONFIG":
						if len(args) == 3 && strings.EqualFold(args[2], "dir") {
							fmt.Fprintf(bw, "*2%s", crlf)
							writeBulk(bw, "dir")
							writeBulk(bw, "/var/lib/redis")
						} else {
							fmt.Fprintf(bw, "*2%s", crlf)
							writeBulk(bw, "dbfilename")
							writeBulk(bw, "dump.rdb")
						}
					case "SET":
						fmt.Fprint(bw, "+OK"+crlf)
					case "GET":
						fmt.Fprint(bw, "$1"+crlf+"1"+crlf)
					case "DEL":
						fmt.Fprint(bw, ":1"+crlf)
					default:
						fmt.Fprint(bw, "-ERR unknown command"+crlf)
					}
					bw.Flush()
				}
			}(conn)
		}
	}()

	out := callWebTool(t, NewToolSet(nil, "").chainRun(), map[string]any{
		"chain_id": "redis-to-shell",
		"target":   ln.Addr().String(),
	})
	if out["status"] != "blocked" {
		t.Fatalf("status = %v, want blocked at the write step: %#v", out["status"], out)
	}
	if got := int(out["stopped_at"].(float64)); got != 3 {
		t.Fatalf("stopped_at = %d, want 3", got)
	}
	ran := out["ran"].([]any)
	if len(ran) != 2 {
		t.Fatalf("ran = %d, want 2", len(ran))
	}
	first := ran[0].(map[string]any)
	if first["ok"] != true || first["protocol"] != "redis" {
		t.Fatalf("first step = %#v", first)
	}
	if !strings.Contains(fmt.Sprint(first["preview"]), "PONG") {
		t.Fatalf("PING preview does not contain PONG: %v", first["preview"])
	}
	second := ran[1].(map[string]any)
	if second["ok"] != true || !strings.Contains(fmt.Sprint(second["preview"]), "dump.rdb") {
		t.Fatalf("CONFIG step = %#v", second)
	}
	if missing := fmt.Sprint(out["missing"]); !strings.Contains(missing, "WRITE_DIR") {
		t.Fatalf("missing = %v, want WRITE_DIR", out["missing"])
	}
}

func TestChainArsenalIDMapping(t *testing.T) {
	for _, id := range []string{"redis-to-shell", "mysql-to-shell", "ssrf-to-internal", "upload-to-shell"} {
		if chainArsenalID(id) == "" {
			t.Fatalf("chain %s has no arsenal payload", id)
		}
	}
	if chainArsenalID("unknown") != "" {
		t.Fatal("an unknown chain invented a payload id")
	}
}

// The SSRF chain maps loopback ports by comparing the vulnerable endpoint's
// response body against a closed-port baseline, then fetches a gopher URL.
func TestChainRunSSRFPortMapAndGopher(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		switch {
		case strings.Contains(u, ":6379"):
			fmt.Fprint(w, "redis_version:7.0.0"+strings.Repeat("x", 80))
		case strings.Contains(u, "gopher://"):
			fmt.Fprint(w, "redis_version:7.0.0")
		default:
			fmt.Fprint(w, "ok")
		}
	}))
	defer srv.Close()
	out := callWebTool(t, NewToolSet(nil, "").chainRun(), map[string]any{
		"chain_id":  "ssrf-to-internal",
		"target":    srv.URL,
		"from_step": 2,
		"vars":      map[string]string{"SSRF_ENDPOINT": "/fetch"},
	})
	if out["status"] != "manual" {
		t.Fatalf("status = %v, want manual at step 4: stopped=%v reason=%v ran=%#v", out["status"], out["stopped_at"], out["reason"], out["ran"])
	}
	ran := out["ran"].([]any)
	if len(ran) != 2 {
		t.Fatalf("ran = %d, want 2", len(ran))
	}
	ports := ran[0].(map[string]any)
	if ports["ok"] != true || !strings.Contains(fmt.Sprint(ports["preview"]), "open=true") {
		t.Fatalf("port map = %#v", ports)
	}
	gopher := ran[1].(map[string]any)
	if gopher["ok"] != true || !strings.Contains(fmt.Sprint(gopher["preview"]), "redis_version") {
		t.Fatalf("gopher = %#v", gopher)
	}
}
