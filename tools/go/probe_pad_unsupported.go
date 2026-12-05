//go:build !linux && !windows

package main

import (
	"context"
	"errors"
	"time"
)

const probePadUnavailable = probePadLinuxOnly

func serveProbePad(_ context.Context, spec ProbePadSpec, ready chan<- error, done chan<- error, removed *ProbeArtifactClaim) {
	reportProbePadRefusal(spec, errors.New(probePadUnavailable), ready, done, removed)
}

// dialProbePad has no owned pad service to reach on this platform.
func dialProbePad(string, time.Duration) (probePadConn, error) {
	return nil, errors.New("owned pad unavailable")
}
