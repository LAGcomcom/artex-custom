//go:build windows

package sandbox

func platformIsolationAvailable() bool { return nativeIsolationAvailable() }
func platformIsolationName() string    { return nativeIsolationName() }

// NativeIsolationName reports the native backend's isolation capability.
func NativeIsolationName() string { return platformIsolationName() }
