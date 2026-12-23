//go:build windows

package sandbox

import (
	"fmt"
	"log"
	"os"

	"golang.org/x/sys/windows"
)

func protectNativeDir(path string) error {
	const ownerDACL = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	sd, err := windows.SecurityDescriptorFromString(ownerDACL)
	if err != nil {
		return fmt.Errorf("parse native directory DACL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read native directory DACL: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("protect native directory %q: %w (the filesystem may not support ACLs, e.g. FAT/exFAT or a network share; set ARTEX_NATIVE_ACL=off to accept inherited permissions)", path, err)
	}
	return nil
}

// Windows does not support syncing a directory handle through File.Sync.
func syncNativeDir(_ *os.Root) error { return nil }

func logNativePlatform(cfg NativeConfig) {
	log.Printf("[native] backend=native isolation=process-only acl=%s workspace=%s state=%s execs=%d/%d job=%dMB/%d",
		cfg.ACL, cfg.WorkspaceRoot, cfg.StateRoot, cfg.MaxExecs, cfg.MaxExecsPerTask, cfg.JobMemoryMB, cfg.JobProcs)

	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		log.Printf("[native] WARNING: cannot open the runner token: %v", err)
		return
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		log.Printf("[native] WARNING: cannot query runner identity: %v", err)
		return
	}
	sid := user.User.Sid
	account, domain, _, err := sid.LookupAccount("")
	if err != nil {
		log.Printf("[native] runner identity sid=%s user=unknown: %v", sid, err)
		return
	}
	if domain != "" {
		account = domain + "\\" + account
	}
	log.Printf("[native] runner identity sid=%s user=%q", sid, account)
}
