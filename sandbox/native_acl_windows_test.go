//go:build windows

package sandbox

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestNativeWindowsProtectDirectory(t *testing.T) {
	dir := t.TempDir()
	for range 2 {
		if err := protectNativeDir(dir); err != nil {
			t.Fatal(err)
		}
	}

	sd := checkNativeWindowsDACL(t, dir, true)
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	// OW is the OWNER RIGHTS SID, so it grants access to the actual
	// directory owner without storing that account's SID in the DACL.
	wantTrustees := map[string]bool{"S-1-3-4": true, "S-1-5-18": true, "S-1-5-32-544": true}
	if got := int(dacl.AceCount); got != len(wantTrustees) {
		t.Fatalf("got %d ACL entries, want %d", got, len(wantTrustees))
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		const inherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
		if !wantTrustees[sid] || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != inherit {
			t.Errorf("unexpected ACL entry for %s: %+v", sid, *ace)
		}
		delete(wantTrustees, sid)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	// Windows may assign BUILTIN\Administrators ownership to new objects
	// created by an elevated process. That trustee has its own explicit ACE.
	if !owner.Equals(user.User.Sid) && owner.String() != "S-1-5-32-544" {
		t.Errorf("directory owner %s, expected token user %s or Administrators", owner, user.User.Sid)
	}
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(path, windows.GENERIC_ALL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatalf("open protected directory under token user %s: %v", user.User.Sid, err)
	}
	if err := windows.CloseHandle(handle); err != nil {
		t.Fatal(err)
	}
}

func TestNativeWindowsWorkspaceDACL(t *testing.T) {
	t.Run("protected", func(t *testing.T) {
		cfg := nativeTestConfig(t)
		const taskID = "acl-task"
		// An existing task directory from the previous release should also
		// receive the restricted DACL when the task runs.
		dir := filepath.Join(cfg.WorkspaceRoot, taskID)
		if err := os.MkdirAll(filepath.Join(dir, "home"), 0700); err != nil {
			t.Fatal(err)
		}
		b, err := NewNativeBackend(cfg)
		if err != nil {
			t.Fatal(err)
		}
		req := nativeTestRequest(t, "echo", "protected")
		req.Workdir = "/workspace/sublayer"
		if got := runNativeTestExec(t, b, taskID, req); got.ExitCode != 0 {
			t.Fatalf("unexpected result: %+v", got)
		}
		for _, path := range []string{b.cfg.WorkspaceRoot, b.cfg.StateRoot, dir,
			filepath.Join(dir, "home"), filepath.Join(dir, "tmp"), filepath.Join(dir, "sublayer")} {
			checkNativeWindowsDACL(t, path, true)
		}
	})

	t.Run("off", func(t *testing.T) {
		resetNativeTestEnv(t)
		parent := t.TempDir()
		if err := protectNativeDir(parent); err != nil {
			t.Fatal(err)
		}
		t.Setenv("ARTEX_NATIVE_WORKSPACE_ROOT", filepath.Join(parent, "tasks"))
		t.Setenv("ARTEX_NATIVE_ALLOW_UNISOLATED", "1")
		t.Setenv("ARTEX_NATIVE_ACL", "off")
		cfg, err := NativeConfigFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		b, err := NewNativeBackend(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got := runNativeTestExec(t, b, "acl-off", nativeTestRequest(t, "echo", "inherited")); got.ExitCode != 0 {
			t.Fatalf("unexpected result: %+v", got)
		}
		dir := filepath.Join(b.cfg.WorkspaceRoot, "acl-off")
		for _, path := range []string{b.cfg.WorkspaceRoot, b.cfg.StateRoot, dir,
			filepath.Join(dir, "home"), filepath.Join(dir, "tmp")} {
			checkNativeWindowsDACL(t, path, false)
		}
	})
}

func checkNativeWindowsDACL(t *testing.T, path string, protected bool) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if got := control&windows.SE_DACL_PROTECTED != 0; got != protected {
		t.Errorf("%q DACL protected=%t, want %t (control=%#x)", path, got, protected, control)
	}
	return sd
}
