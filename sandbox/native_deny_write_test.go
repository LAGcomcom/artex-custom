//go:build linux || windows

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestProtectDenyWrite(t *testing.T) {
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		t.Skip("running as root: permission bits do not prevent writes")
	}
	root := t.TempDir()
	protected := filepath.Join(root, "protected")
	open := filepath.Join(root, "open")
	for _, dir := range []string{protected, open} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	restore, err := protectDenyWrite(NativeConfig{DenyWrite: []string{protected}})
	if err != nil {
		t.Fatalf("protectDenyWrite: %v", err)
	}
	t.Cleanup(func() { _ = restore() })

	if err := os.WriteFile(filepath.Join(protected, "x"), []byte("x"), 0o600); err == nil {
		t.Fatal("write to protected directory succeeded, want denial")
	}
	if err := os.WriteFile(filepath.Join(open, "x"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write to unprotected directory: %v", err)
	}

	if err := restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	// restore must be idempotent.
	if err := restore(); err != nil {
		t.Fatalf("second restore: %v", err)
	}
	if err := os.WriteFile(filepath.Join(protected, "x"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write after restore: %v", err)
	}
}

func TestProtectDenyWriteEmptyAndMissing(t *testing.T) {
	restore, err := protectDenyWrite(NativeConfig{})
	if err != nil {
		t.Fatalf("protectDenyWrite with empty list: %v", err)
	}
	if restore == nil {
		t.Fatal("protectDenyWrite returned a nil restore for an empty list")
	}
	if err := restore(); err != nil {
		t.Fatalf("no-op restore: %v", err)
	}
	if err := restore(); err != nil {
		t.Fatalf("second no-op restore: %v", err)
	}

	missing := filepath.Join(t.TempDir(), "missing")
	restore, err = protectDenyWrite(NativeConfig{DenyWrite: []string{missing}})
	if err != nil {
		t.Fatalf("protectDenyWrite with missing path: %v", err)
	}
	if err := restore(); err != nil {
		t.Fatalf("restore after missing path: %v", err)
	}
	if err := restore(); err != nil {
		t.Fatalf("second restore after missing path: %v", err)
	}
}

func TestDenyWriteViolation(t *testing.T) {
	root := t.TempDir()
	protected := filepath.Join(root, "protected")
	deny := []string{protected}

	cases := []struct {
		name string
		path string
		hit  bool
	}{
		{"exact path", protected, true},
		{"trailing separator", protected + string(filepath.Separator), true},
		{"child", filepath.Join(protected, "x"), true},
		{"nested child", filepath.Join(protected, "a", "b", "c.txt"), true},
		{"sibling with shared prefix", protected + "2" + string(filepath.Separator) + "x", false},
		{"parent", root, false},
		{"other directory", filepath.Join(root, "open", "x"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := denyWriteViolation(tc.path, deny)
			if tc.hit {
				if err == nil {
					t.Fatalf("denyWriteViolation(%q) = nil, want error", tc.path)
				}
				want := fmt.Sprintf("write denied: %s (protected path)", tc.path)
				if err.Error() != want {
					t.Fatalf("denyWriteViolation(%q) = %q, want %q", tc.path, err, want)
				}
			} else if err != nil {
				t.Fatalf("denyWriteViolation(%q) = %v, want nil", tc.path, err)
			}
		})
	}

	uncleaned := protected + string(filepath.Separator) + "a" + string(filepath.Separator) + ".." + string(filepath.Separator) + "x"
	if err := denyWriteViolation(uncleaned, deny); err == nil {
		t.Fatalf("denyWriteViolation(%q) = nil, want error", uncleaned)
	}
	if err := denyWriteViolation(protected, nil); err != nil {
		t.Fatalf("denyWriteViolation with empty deny list = %v, want nil", err)
	}

	upper := strings.ToUpper(filepath.Join(protected, "x"))
	err := denyWriteViolation(upper, deny)
	if runtime.GOOS == "windows" {
		if err == nil {
			t.Fatalf("denyWriteViolation(%q) = nil, want case-insensitive match", upper)
		}
	} else if err != nil {
		t.Fatalf("denyWriteViolation(%q) = %v, want nil (case-sensitive on Unix)", upper, err)
	}
}
