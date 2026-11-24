//go:build !linux

package fsutil

// CannotCreateIn cannot be told for certain here: on macOS an access list can
// allow making folders and nothing else.
func CannotCreateIn(string) bool { return false }
