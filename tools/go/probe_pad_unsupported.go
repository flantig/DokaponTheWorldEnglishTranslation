//go:build !linux

package main

import (
	"context"
	"errors"
	"time"
)

const probePadUnavailable = "the owned event-sink, uinput and private X11 pad services require Linux"

// Report both startup and completion so lifecycle cleanup can finish normally.
func serveProbePad(_ context.Context, spec ProbePadSpec, ready chan<- error, done chan<- error, removed *ProbeArtifactClaim) {
	if removed != nil {
		*removed = ProbeArtifactClaim{}
	}
	if spec.Published != nil {
		*spec.Published = ProbeArtifactClaim{}
	}
	err := errors.New(probePadUnavailable)
	ready <- err
	done <- err
}

// dialProbePad has no owned pad service to reach on this platform.
func dialProbePad(string, time.Duration) (probePadConn, error) {
	return nil, errors.New("owned pad unavailable")
}
