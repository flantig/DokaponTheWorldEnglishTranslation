package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestMain points the temporary folder at its canonical form before any test
// runs. The pinned-input check refuses a path that is not exactly its
// filepath.EvalSymlinks form, and on Windows that form expands 8.3 short
// names: a %TEMP% such as C:\Users\ADMINI~1\... would make every t.TempDir
// fixture a refused pin. Gotcha: only the tests' own folder is rewritten;
// production keeps refusing short or link paths.
func TestMain(m *testing.M) {
	long, err := filepath.EvalSymlinks(os.TempDir())
	switch {
	case err != nil:
		fmt.Fprintf(os.Stderr, "TestMain: cannot canonicalize temporary folder %q: %v\n", os.TempDir(), err)
	case long != os.TempDir():
		for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
			_ = os.Setenv(name, long)
		}
	}
	os.Exit(m.Run())
}

// TestTempDirCanonical guards TestMain: fixtures under os.TempDir must pass
// the pinned-input check's exact-path rule on every platform.
func TestTempDirCanonical(t *testing.T) {
	long, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil || long != os.TempDir() {
		t.Fatalf("temporary folder %q is not canonical (%q, %v)", os.TempDir(), long, err)
	}
}
