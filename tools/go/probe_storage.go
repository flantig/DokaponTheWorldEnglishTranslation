package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// observeProbeStorage reads only explicit pinned private directories. It returns
// available bytes, with no resource policy or effects; callers decide whether
// low space blocks work. The serialized lifecycle owns the budget and its pins.
func observeProbeStorage(budget *ProbeArtifactBudget, paths []string) (minimumFree uint64, err error) {
	if budget == nil || len(paths) == 0 {
		return 0, fmt.Errorf("storage observation requires owned directory pins and paths")
	}
	minimumFree = ^uint64(0)
	seen := map[string]bool{}
	for _, path := range paths {
		pin := budget.Roots[path]
		snapshotPin := budget.SnapshotRoots[path]
		if pin != nil && snapshotPin != nil && !os.SameFile(pin, snapshotPin) {
			return 0, fmt.Errorf("storage observation directory pins conflict at %s", path)
		}
		if pin == nil {
			pin = snapshotPin
		}
		if pin == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return 0, fmt.Errorf("storage observation lacks a canonical private pin at %s", path)
		}
		if seen[path] {
			continue
		}
		seen[path] = true
		info, pathErr := os.Lstat(path)
		canonical, canonicalErr := filepath.EvalSymlinks(path)
		if pathErr != nil || canonicalErr != nil || canonical != path || !os.SameFile(pin, info) || !info.IsDir() {
			return 0, fmt.Errorf("storage observation path authority differs at %s", path)
		}
		if _, _, _, err := probeFileAuthority(path, info, probePrivateDirectory); err != nil {
			return 0, fmt.Errorf("storage observation path owner differs at %s", path)
		}
		directory, err := openProbeDirectory(path, false)
		if err != nil {
			return 0, err
		}
		opened, openErr := directory.Stat()
		if openErr != nil || !os.SameFile(pin, opened) || opened.Mode() != info.Mode() {
			directory.Close()
			return 0, fmt.Errorf("storage observation descriptor authority differs at %s", path)
		}
		if _, _, _, err := probeFileAuthority(path, opened, probePrivateDirectory); err != nil {
			directory.Close()
			return 0, fmt.Errorf("storage observation descriptor owner differs at %s", path)
		}
		available, spaceErr := probeAvailableStorage(directory)
		closeErr := directory.Close()
		if spaceErr != nil || closeErr != nil {
			return 0, fmt.Errorf("storage observation unavailable at %s", path)
		}
		current, currentErr := os.Lstat(path)
		resolved, resolveErr := filepath.EvalSymlinks(path)
		if currentErr != nil || resolveErr != nil || resolved != path || !os.SameFile(pin, current) || current.Mode() != opened.Mode() {
			return 0, fmt.Errorf("storage observation path changed at %s", path)
		}
		if _, _, _, err := probeFileAuthority(path, current, probePrivateDirectory); err != nil {
			return 0, fmt.Errorf("storage observation owner changed at %s", path)
		}
		minimumFree = min(minimumFree, available)
	}
	return minimumFree, nil
}
