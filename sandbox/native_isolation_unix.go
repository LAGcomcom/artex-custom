//go:build linux

package sandbox

func platformIsolationAvailable() bool { return nativeIsolationAvailable() }
func platformIsolationName() string    { return nativeIsolationName() }

// NativeIsolationName reports the isolation level available on the host.
func NativeIsolationName() string { return platformIsolationName() }
