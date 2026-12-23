//go:build windows

package sandbox

func nativeIsolationAvailable() bool { return false }
func nativeIsolationName() string    { return "process-only" }

func configureNativeIsolation(_ *NativeConfig) error { return nil }
func (cfg NativeConfig) isolationAvailable() bool    { return false }
func (b *NativeBackend) LandlockMode() string        { return "" }

func wrapNativeArgv(_ NativeConfig, _, target string, args []string) (string, []string, error) {
	return target, append([]string{target}, args...), nil
}
