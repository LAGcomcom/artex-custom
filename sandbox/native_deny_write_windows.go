//go:build windows

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
)

// windowsDenyWriteEntry remembers the security descriptor a path had before
// the deny-write ACE was added, so restore can put the original DACL back.
type windowsDenyWriteEntry struct {
	path     string
	sd       *windows.SECURITY_DESCRIPTOR
	control  windows.SECURITY_DESCRIPTOR_CONTROL
	restored bool
}

// windowsDenyWriteGuard serializes and memoizes restore.
type windowsDenyWriteGuard struct {
	mu      sync.Mutex
	entries []*windowsDenyWriteEntry
}

func (g *windowsDenyWriteGuard) restore() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	var errs []error
	for i := len(g.entries) - 1; i >= 0; i-- {
		entry := g.entries[i]
		if entry.restored {
			continue
		}
		if err := restoreWindowsDenyWriteDACL(entry); err != nil {
			errs = append(errs, err)
			continue
		}
		entry.restored = true
	}
	return errors.Join(errs...)
}

// protectDenyWrite adds a deny-write ACE for the current process user to every
// existing path in cfg.DenyWrite. The returned restore puts the original
// security descriptors back; it is safe to call more than once.
func protectDenyWrite(cfg NativeConfig) (func() error, error) {
	if len(cfg.DenyWrite) == 0 {
		return func() error { return nil }, nil
	}
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return nil, fmt.Errorf("protect deny-write paths: open process token: %w", err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("protect deny-write paths: query process user: %w", err)
	}
	guard := &windowsDenyWriteGuard{}
	for _, raw := range cfg.DenyWrite {
		path := strings.TrimSpace(raw)
		if path == "" {
			continue
		}
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return rollbackWindowsDenyWrite(guard, fmt.Errorf("protect deny-write path %q: %w", path, err))
		}
		entry, err := addWindowsDenyWriteACE(path, info.IsDir(), user.User.Sid)
		if err != nil {
			return rollbackWindowsDenyWrite(guard, err)
		}
		guard.entries = append(guard.entries, entry)
	}
	return guard.restore, nil
}

func rollbackWindowsDenyWrite(guard *windowsDenyWriteGuard, cause error) (func() error, error) {
	if err := guard.restore(); err != nil {
		cause = errors.Join(cause, fmt.Errorf("rollback deny-write protection: %w", err))
	}
	return nil, cause
}

func addWindowsDenyWriteACE(path string, isDir bool, sid *windows.SID) (*windowsDenyWriteEntry, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, fmt.Errorf("read security descriptor for %q: %w", path, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		return nil, fmt.Errorf("read security descriptor control for %q: %w", path, err)
	}
	oldDACL, _, err := sd.DACL()
	if err != nil {
		return nil, fmt.Errorf("read DACL for %q: %w", path, err)
	}
	entry := &windowsDenyWriteEntry{path: path, sd: sd, control: control}

	ea := windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.FILE_GENERIC_WRITE,
		AccessMode:        windows.DENY_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
	if isDir {
		// Existing and future children inherit the deny-write ACE.
		ea.Inheritance = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	dacl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{ea}, oldDACL)
	runtime.KeepAlive(sid) // TrusteeValue is a uintptr; keep the SID alive across the call.
	if err != nil {
		return nil, fmt.Errorf("build deny-write DACL for %q: %w", path, err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windowsDenyWriteDACLInfo(control), nil, nil, dacl, nil); err != nil {
		return nil, fmt.Errorf("set deny-write DACL for %q: %w", path, err)
	}
	runtime.KeepAlive(dacl)
	return entry, nil
}

func restoreWindowsDenyWriteDACL(entry *windowsDenyWriteEntry) error {
	dacl, _, err := entry.sd.DACL()
	if err != nil {
		return fmt.Errorf("read original DACL for %q: %w", entry.path, err)
	}
	if err := windows.SetNamedSecurityInfo(entry.path, windows.SE_FILE_OBJECT, windowsDenyWriteDACLInfo(entry.control), nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("restore DACL for %q: %w", entry.path, err)
	}
	return nil
}

// windowsDenyWriteDACLInfo keeps the original DACL inheritance state while
// replacing the DACL.
func windowsDenyWriteDACLInfo(control windows.SECURITY_DESCRIPTOR_CONTROL) windows.SECURITY_INFORMATION {
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		info |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	return info
}
