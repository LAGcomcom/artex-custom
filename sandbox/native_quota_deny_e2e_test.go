package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeQuotaAndDenyWriteE2E(t *testing.T) {
	root := t.TempDir()
	protected := filepath.Join(root, "protected")
	if err := os.MkdirAll(protected, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := NativeConfig{
		WorkspaceRoot:   filepath.Join(root, "tasks"),
		AllowUnisolated: true,
		HomeMode:        "host",
		ProxyMode:       "off",
		ToolDir:         filepath.Join(root, "tools"),
		TaskDiskLimitMB: 8,
		DenyWrite:       []string{protected},
	}
	b, err := NewNativeBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	ctx := context.Background()

	// Deny-write: writing into the protected path fails, elsewhere succeeds.
	res, err := b.Exec(ctx, "guard", ExecRequest{
		Argv:      []string{"python", "-c", "open(r'" + filepath.Join(protected, "x.txt") + "','w').write('x')"},
		TimeoutMS: 30000,
	})
	if err != nil || res.ExitCode == 0 {
		t.Errorf("protected write should fail: exit=%d err=%v stderr=%.200s", res.ExitCode, err, res.Stderr)
	}
	okRes, err := b.Exec(ctx, "guard", ExecRequest{
		Argv:      []string{"python", "-c", "open('allowed.txt','w').write('ok'); print('written')"},
		TimeoutMS: 30000,
	})
	if err != nil || okRes.ExitCode != 0 || !strings.Contains(okRes.Stdout, "written") {
		t.Errorf("allowed write failed: %+v err=%v", okRes, err)
	}

	// Quota: writing past the 8 MB limit terminates the process.
	start := time.Now()
	q, err := b.Exec(ctx, "quota", ExecRequest{
		Argv:      []string{"python", "-c", "f=open('big.bin','wb')\nfor i in range(64): f.write(b'x'*1048576); f.flush()\nprint('done')"},
		TimeoutMS: 60000,
	})
	elapsed := time.Since(start)
	t.Logf("quota exec: exit=%d err=%v timedout=%v elapsed=%v stderr=%.200s", q.ExitCode, err, q.TimedOut, elapsed, q.Stderr)
	if info, statErr := os.Stat(filepath.Join(cfg.WorkspaceRoot, "quota", "big.bin")); statErr == nil && info.Size() > 16<<20 {
		t.Errorf("quota not enforced: file is %d bytes", info.Size())
	} else if statErr != nil && !os.IsNotExist(statErr) {
		t.Fatalf("quota file: %v", statErr)
	}
}
