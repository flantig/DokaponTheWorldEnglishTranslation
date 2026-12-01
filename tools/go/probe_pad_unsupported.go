//go:build !linux

package main

import (
	"context"
	"errors"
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
