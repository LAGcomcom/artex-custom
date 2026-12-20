package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestPivotTunnelUsesWorkspaceProxychainsConfig(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "skills", "pivot-tunnel", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	if strings.Contains(body, ">> /etc/proxychains4.conf") || strings.Contains(body, "echo \"socks5") {
		t.Fatal("pivot-tunnel still writes /etc/proxychains4.conf; the worker root is read-only")
	}
	for _, want := range []string{`PCONF="$PWD/.artex-proxychains.conf"`, `proxychains4 -f "$PCONF"`, "test -w"} {
		if !strings.Contains(body, want) {
			t.Errorf("pivot-tunnel is missing %q", want)
		}
	}
	// The config must be writable in a plain workspace directory; the same
	// printf is what the skill tells the model to run.
	dir := t.TempDir()
	conf := filepath.Join(dir, ".artex-proxychains.conf")
	if err := os.WriteFile(conf, []byte("strict_chain\nproxy_dns\n[ProxyList]\nsocks5 127.0.0.1 1080\n"), 0o600); err != nil {
		t.Fatalf("workspace proxychains config is not writable: %v", err)
	}
	if b, err := os.ReadFile(conf); err != nil || !strings.Contains(string(b), "socks5 127.0.0.1 1080") {
		t.Fatalf("workspace proxychains config unreadable: %v %q", err, b)
	}
}

func TestSkillWorkerDirUsesWorkerRootInSandbox(t *testing.T) {
	defer func() { SetSandboxExecutor(nil) }()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	sandboxCtx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "1"})
	if got := SkillWorkerDir(sandboxCtx, "/panel/skills/api-recon"); got != "/app/skills/api-recon" {
		t.Fatalf("sandbox skill dir = %q, want /app/skills/api-recon", got)
	}
	if got := SkillWorkerDir(t.Context(), "/panel/skills/api-recon"); got != "/panel/skills/api-recon" {
		t.Fatalf("chat/planner without sandbox context must keep panel path, got %q", got)
	}
	SetSandboxExecutor(nil)
	if got := SkillWorkerDir(t.Context(), "/panel/skills/api-recon"); got != "/panel/skills/api-recon" {
		t.Fatalf("local skill dir = %q, want the panel path", got)
	}
}
