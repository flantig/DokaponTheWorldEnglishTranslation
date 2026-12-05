//go:build !linux && !windows

package main

import (
	"errors"
	"os"
)

// The capture restriction acts on a held folder handle per platform: a mode
// change on Linux, one deny-write ACE on Windows (plan 1.7a). Until a
// platform supplies its pair, a refuse-capture request refuses before the
// folder changes.
func restrictProbeDirectory(*os.File) error {
	return errors.New("capture restriction is not available on this platform")
}

func restoreProbeDirectory(*os.File) error { return nil }
