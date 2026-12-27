//go:build linux && !amd64 && !arm64

package looker

import (
	"errors"
	"runtime"
)

const sysStatx = 0

// Lock fails: recognizing programs is not built for this processor.
func Lock() error {
	return errors.New("recognizing programs is not available on this processor (" + runtime.GOARCH + ")")
}
