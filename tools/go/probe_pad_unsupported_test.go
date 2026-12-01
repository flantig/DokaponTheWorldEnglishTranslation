//go:build !linux

package main

import (
	"context"
	"os"
	"testing"
)

func TestUnsupportedProbePad(t *testing.T) {
	root := t.TempDir()
	for _, backend := range []string{"event-sink", "uinput", "private-x11"} {
		published, removed := ProbeArtifactClaim{ID: "old"}, ProbeArtifactClaim{ID: "old"}
		ready, done := make(chan error, 1), make(chan error, 1)
		serveProbePad(context.Background(), ProbePadSpec{Root: root, Backend: backend, Published: &published}, ready, done, &removed)
		if len(ready) != 1 || len(done) != 1 {
			t.Fatalf("%s did not report both startup and completion", backend)
		}
		startErr, stopErr := <-ready, <-done
		if startErr == nil || startErr.Error() != probePadUnavailable || stopErr != startErr {
			t.Fatalf("%s refusal: startup %v, completion %v", backend, startErr, stopErr)
		}
		if published != (ProbeArtifactClaim{}) || removed != (ProbeArtifactClaim{}) {
			t.Fatalf("%s reported an artifact", backend)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("unsupported pad changed root: %v, %v", entries, err)
	}
}
