//go:build !unix

package evidence

// syncDir does nothing here. Windows has no directory fsync: FlushFileBuffers
// on a directory handle fails with "Access is denied", so the old unconditional
// d.Sync() turned every evidence write into a 422 on this platform. The body
// file itself is still flushed before the rename (writeBody calls f.Sync), which
// is what actually has to be durable; the directory entry only orders the
// rename.
func syncDir(string) error { return nil }
