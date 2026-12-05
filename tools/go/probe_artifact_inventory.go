package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// probeInode is the part of an Lstat result that os.FileInfo does not expose.
// A negative ChangeNS means the change time is unknown.
type probeInode struct {
	UID      uint32
	Links    uint64
	ChangeNS int64
}

// probeObservation is one observed state of a file or folder: the Lstat
// result and the change time read with it. os.FileInfo carries no change time
// on Windows, so the budget keeps it beside the stored result; on Linux it is
// the same ctime the Lstat result holds.
type probeObservation struct {
	info     os.FileInfo
	changeNS int64
}

// observeProbeState pairs an Lstat result of path with its change time. On
// Windows that is a fresh handle read, so it is taken right after the Lstat.
func observeProbeState(path string, info os.FileInfo) probeObservation {
	if info == nil {
		return probeObservation{changeNS: -1}
	}
	return probeObservation{info: info, changeNS: probeInodeFacts(path, info).ChangeNS}
}

// probeSameState reports whether two observations show the same inode in the
// same state: size, modification time, mode and change time. An unknown change
// time never counts as the same state.
func probeSameState(a, b probeObservation) bool {
	return a.info != nil && b.info != nil && os.SameFile(a.info, b.info) && a.info.Size() == b.info.Size() && a.info.ModTime().Equal(b.info.ModTime()) && a.info.Mode() == b.info.Mode() && a.changeNS >= 0 && a.changeNS == b.changeNS
}

// probeArtifactRefusal is an entry the accounting refuses: a name with no
// claim under the run root, or a file that breaks a shape rule (hard link,
// foreign access, not a regular file, a replaced or changed immutable file).
// It carries the facts for the go-artifact-refusal event. The budget records
// the path as refused and charged: the refusal is returned once and the path
// is admitted afterwards, so the refusal event and the stop records can
// still be written.
type probeArtifactRefusal struct {
	Rule     string `json:"rule"`
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	Mode     string `json:"mode"`
	UID      uint32 `json:"uid"`
	MTime    string `json:"mtime"`
	CTimeNS  int64  `json:"ctime_ns"`
	Links    uint64 `json:"nlink"`
	Detected string `json:"detected"`
	message  string
}

func (r *probeArtifactRefusal) Error() string {
	return fmt.Sprintf("%s: %s (rule %s, detected %s)", r.message, r.Path, r.Rule, r.Detected)
}

// newProbeArtifactRefusal collects the facts of a refused entry from its Lstat
// result. The first 16 bytes are read only when Lstat says regular file, and
// the open neither follows a link nor blocks on a FIFO swapped in since.
func newProbeArtifactRefusal(rule, message, path string, info os.FileInfo) *probeArtifactRefusal {
	facts := probeInodeFacts(path, info)
	refusal := &probeArtifactRefusal{Rule: rule, Path: path, Size: info.Size(), Mode: info.Mode().String(), UID: facts.UID, MTime: info.ModTime().UTC().Format(time.RFC3339Nano), CTimeNS: facts.ChangeNS, Links: facts.Links, message: message}
	mode := info.Mode()
	switch {
	case mode&os.ModeSymlink != 0:
		refusal.Detected = "symlink"
	case mode.IsDir():
		refusal.Detected = "directory"
	case mode&os.ModeNamedPipe != 0:
		refusal.Detected = "fifo"
	case mode&os.ModeSocket != 0:
		refusal.Detected = "socket"
	case !mode.IsRegular():
		refusal.Detected = "other"
	default:
		refusal.Detected = "unreadable"
		file, err := openProbeFileAt(nil, path, os.O_RDONLY, 0)
		if err != nil {
			break
		}
		head := make([]byte, 16)
		count, _ := io.ReadFull(file, head)
		_ = file.Close()
		head = head[:count]
		trimmed := bytes.TrimLeft(head, " \t\r\n")
		switch {
		case count == 0:
			refusal.Detected = "empty"
		case bytes.HasPrefix(head, []byte("\x89PNG")):
			refusal.Detected = "png"
		case bytes.HasPrefix(head, []byte{0xff, 0xd8, 0xff}):
			refusal.Detected = "jpeg"
		case len(trimmed) != 0 && (trimmed[0] == '{' || trimmed[0] == '['):
			refusal.Detected = "json"
		case utf8.Valid(head) && bytes.IndexByte(head, 0) < 0:
			refusal.Detected = "text"
		default:
			refusal.Detected = "binary"
		}
	}
	return refusal
}

// probeArtifactRoot returns the pin of a root or snapshot root.
func probeArtifactRoot(budget *ProbeArtifactBudget, directory string) (os.FileInfo, bool) {
	if pin, ok := budget.Roots[directory]; ok {
		return pin, true
	}
	pin, ok := budget.SnapshotRoots[directory]
	return pin, ok
}

// probeUnderRoots reports whether path lies strictly inside a root or
// snapshot root. It looks up each ancestor, so its cost does not grow with
// the number of part folders registered as roots.
func probeUnderRoots(budget *ProbeArtifactBudget, path string) bool {
	for ancestor := filepath.Dir(path); ; ancestor = filepath.Dir(ancestor) {
		if _, root := probeArtifactRoot(budget, ancestor); root {
			return true
		}
		if filepath.Dir(ancestor) == ancestor {
			return false
		}
	}
}

// probeNameNeedsClaim reports whether the unclaimed-name rule covers path:
// it lies under the run root, outside the emulator's profile tree and the
// snapshot roots, and the first walk (which records the baseline) is done.
func probeNameNeedsClaim(budget *ProbeArtifactBudget, path string) bool {
	if budget.RunRoot == "" || budget.stamps == nil || !strings.HasPrefix(path, budget.RunRoot+string(filepath.Separator)) {
		return false
	}
	if budget.ProfileTree != "" && (path == budget.ProfileTree || strings.HasPrefix(path, budget.ProfileTree+string(filepath.Separator))) {
		return false
	}
	if _, snapshot := budget.SnapshotRoots[filepath.Dir(path)]; snapshot {
		return false
	}
	if _, root := probeArtifactRoot(budget, path); root {
		return false
	}
	_, native := budget.NativeFiles[path]
	return !native && !budget.Baseline[path] && budget.refused[path] == nil && len(budget.pathClaims[path]) == 0
}

// probeInventory is what one walk saw. listed holds each listed directory
// with the stamp taken before listing it.
type probeInventory struct {
	current, visited, listed map[string]os.FileInfo
	settingsTemp             string
	refusals                 []*probeArtifactRefusal
}

// inventoryProbeArtifacts lists dirs and inspects the exact files, applying
// every entry rule. With recurse it descends into every subdirectory (the
// full walk); otherwise only into directories without a stamp yet, so a new
// folder is listed once and stamped. Each directory entered is checked with
// the pins of itself and of its root ancestors. An entry that breaks a shape
// rule or has no claim becomes a refusal and is still charged; any other
// problem ends the walk with an error. current keeps what was seen before an
// error, so exposure can still grow.
func inventoryProbeArtifacts(budget *ProbeArtifactBudget, dirs, files []string, recurse bool, settingsPath string) (probeInventory, error) {
	inventory := probeInventory{current: map[string]os.FileInfo{}, visited: map[string]os.FileInfo{}, listed: map[string]os.FileInfo{}}
	directoryLimit := min(budget.MaxFiles, uint64(1<<20))
	directoryIDs := map[[2]uint64]string{}
	// enter checks one directory, and the pins of its root ancestors, once.
	var enter func(directory string) (os.FileInfo, error)
	enter = func(directory string) (os.FileInfo, error) {
		if info := inventory.visited[directory]; info != nil {
			return info, nil
		}
		info, err := os.Lstat(directory)
		resolved, resolveErr := filepath.EvalSymlinks(directory)
		if pin, root := probeArtifactRoot(budget, directory); root {
			if err != nil || resolveErr != nil || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || filepath.Dir(directory) == directory || resolved != directory || pin == nil || !info.IsDir() || !os.SameFile(pin, info) {
				return nil, fmt.Errorf("artifact root is not its pinned private0700 directory: %s", directory)
			}
			if _, _, _, err := probeFileAuthority(directory, info, probePrivateDirectory); err != nil {
				return nil, fmt.Errorf("artifact root is not owned by this user: %s", directory)
			}
		}
		if err != nil || resolveErr != nil || resolved != directory || !info.IsDir() {
			return nil, fmt.Errorf("artifact inventory directory changed: %s", directory)
		}
		for ancestor := filepath.Dir(directory); filepath.Dir(ancestor) != ancestor; ancestor = filepath.Dir(ancestor) {
			if pin, root := probeArtifactRoot(budget, ancestor); root {
				if _, err := enter(ancestor); err != nil {
					return nil, err
				}
				if pin == nil || !os.SameFile(pin, inventory.visited[ancestor]) {
					return nil, fmt.Errorf("artifact root is not its pinned private0700 directory: %s", ancestor)
				}
				break // That root's own entry checked its ancestors.
			}
		}
		identity, _, info, err := probeFileAuthority(directory, info, probeNoForeignWrites)
		if err != nil {
			return nil, fmt.Errorf("artifact inventory directory owner differs: %s", directory)
		}
		if priorPath, alias := directoryIDs[identity]; alias && priorPath != directory {
			return nil, fmt.Errorf("artifact directory alias is not admitted: %s", directory)
		}
		directoryIDs[identity] = directory
		inventory.visited[directory] = info
		return info, nil
	}
	refuse := func(rule, message, path string, info os.FileInfo) {
		inventory.refusals = append(inventory.refusals, newProbeArtifactRefusal(rule, message, path, info))
		if info.Mode().IsRegular() {
			inventory.current[path] = info
		}
	}
	// inspect applies the file rules to one non-directory entry.
	inspect := func(directory, path string, info os.FileInfo) error {
		settingsCandidate := settingsPath != "" && filepath.Dir(path) == filepath.Dir(settingsPath) && strings.HasPrefix(path, settingsPath+".")
		if settingsCandidate && (!budget.NativeSettings.Armed || !info.Mode().IsRegular()) {
			return fmt.Errorf("native settings staging file is not admitted: %s", path)
		}
		_, native := budget.NativeFiles[path]
		if native {
			name := filepath.Base(path)
			if name == probePlaytimeFile {
				parent := budget.Roots[directory]
				if !info.Mode().IsRegular() || info.Size() > probePlaytimeRowBytes || parent == nil || !os.SameFile(parent, inventory.visited[directory]) {
					return fmt.Errorf("native playtime exceeds its single-row or private regular-file contract: %s", path)
				}
			}
			if slices.Contains(probeVulkanCacheFiles[:], name) {
				parent := budget.Roots[directory]
				_, _, _, privacyErr := probeFileAuthority(directory, parent, probePrivateDirectory)
				if !info.Mode().IsRegular() || privacyErr != nil || !os.SameFile(parent, inventory.visited[directory]) {
					return fmt.Errorf("native Vulkan cache is not its exclusive regular file and pinned parent: %s", path)
				}
			}
		}
		if budget.refused[path] != nil {
			// Refused once and charged since; reported only the first time.
			if info.Mode().IsRegular() {
				inventory.current[path] = info
			}
			return nil
		}
		ownedSocket := native && info.Mode()&os.ModeSocket != 0
		const shape = "artifact is not an exclusive owned regular file"
		if !info.Mode().IsRegular() && !ownedSocket {
			refuse("not-regular", shape, path, info)
			return nil
		}
		_, links, verified, authorityErr := probeFileAuthority(path, info, probeNoForeignWrites)
		switch {
		case authorityErr != nil:
			refuse("foreign-access", shape, path, info)
			return nil
		case links != 1:
			refuse("hard-link", shape, path, info)
			return nil
		case probeNameNeedsClaim(budget, path):
			refuse("unclaimed-name", "artifact name has no claim", path, verified)
			return nil
		}
		inventory.current[path] = verified
		if settingsCandidate {
			suffix := strings.TrimPrefix(path, settingsPath+".")
			_, _, _, privateErr := probeFileAuthority(path, verified, probePrivateFile)
			if len(suffix) != 6 || strings.Trim(suffix, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" || privateErr != nil || verified.Size() > 1<<20 || inventory.settingsTemp != "" {
				return fmt.Errorf("native settings staging file exceeds its exact slot: %s", path)
			}
			inventory.settingsTemp = path
			if !os.SameFile(budget.NativeSettings.Parent, inventory.visited[directory]) {
				return fmt.Errorf("native settings staging parent differs")
			}
			if prior := budget.observed[path]; prior.info != nil && !os.SameFile(prior.info, verified) {
				return fmt.Errorf("native settings staging inode changed: %s", path)
			}
		}
		if len(inventory.current) > 1<<20 {
			return fmt.Errorf("artifact file inventory exceeds its proof limit")
		}
		return nil
	}
	queue := slices.Clone(dirs)
	queued := map[string]bool{}
	for _, directory := range queue {
		queued[directory] = true
	}
	for len(queue) != 0 {
		directory := queue[0]
		queue = queue[1:]
		delete(queued, directory)
		if uint64(len(inventory.listed)+len(queue)+1) > directoryLimit {
			return inventory, fmt.Errorf("artifact directory inventory exceeds its proof limit")
		}
		if _, seen := inventory.listed[directory]; seen {
			continue
		}
		info, err := enter(directory)
		if err != nil {
			return inventory, err
		}
		file, err := os.Open(directory)
		if err != nil {
			return inventory, err
		}
		opened, statErr := file.Stat()
		var entries []os.DirEntry
		var readErr error
		for {
			var batch []os.DirEntry
			batch, readErr = file.ReadDir(256)
			entries = append(entries, batch...)
			if len(entries) > 1<<20 || readErr != nil {
				break
			}
		}
		closeErr := file.Close()
		if statErr != nil || !os.SameFile(info, opened) || readErr != nil && readErr != io.EOF || closeErr != nil || len(entries) > 1<<20 {
			return inventory, fmt.Errorf("artifact inventory exceeds its bounded directory read: %s", directory)
		}
		inventory.listed[directory] = info
		for _, entry := range entries {
			path := filepath.Join(directory, entry.Name())
			info, err := os.Lstat(path)
			if err != nil {
				return inventory, fmt.Errorf("artifact inventory entry unavailable: %s", path)
			}
			if !info.IsDir() {
				if err := inspect(directory, path, info); err != nil {
					return inventory, err
				}
				continue
			}
			if _, native := budget.NativeFiles[path]; native {
				return inventory, fmt.Errorf("native artifact is a directory: %s", path)
			}
			if settingsPath != "" && filepath.Dir(path) == filepath.Dir(settingsPath) && strings.HasPrefix(path, settingsPath+".") {
				return inventory, fmt.Errorf("native settings staging file is not admitted: %s", path)
			}
			if _, snapshot := budget.SnapshotRoots[directory]; snapshot {
				return inventory, fmt.Errorf("artifact snapshot root contains a directory")
			}
			if probeNameNeedsClaim(budget, path) && budget.stamps[path].info == nil {
				refuse("unclaimed-name", "artifact folder has no claim", path, info)
			}
			if _, seen := inventory.listed[path]; seen || queued[path] || !recurse && budget.stamps[path].info != nil {
				continue
			}
			if uint64(len(inventory.listed)+len(queue)) >= directoryLimit {
				return inventory, fmt.Errorf("artifact directory inventory exceeds its proof limit")
			}
			queue = append(queue, path)
			queued[path] = true
		}
	}
	for _, path := range files {
		if _, seen := inventory.current[path]; seen {
			continue
		}
		directory := filepath.Dir(path)
		if _, listed := inventory.listed[directory]; listed {
			continue // Its listing already inspected it, or it is absent.
		}
		if _, err := enter(directory); err != nil {
			return inventory, err
		}
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return inventory, fmt.Errorf("artifact inventory entry unavailable: %s", path)
		}
		if info.IsDir() {
			return inventory, fmt.Errorf("artifact claim names a directory: %s", path)
		}
		if err := inspect(directory, path, info); err != nil {
			return inventory, err
		}
	}
	return inventory, nil
}

// probeExposureTotals are the unclamped file and byte sums of the stored
// exposure. The native settings slot is added only at decision time.
type probeExposureTotals struct {
	OrdinaryFiles, OrdinaryBytes, FinalizerFiles, FinalizerBytes uint64
}

// sumProbeExposure recounts the stored totals from the budget maps. Exposure
// per path is the maximum of measured high-water and every claim charged to
// it; a path is finalizer class when any of its claims is. A snapshot claim is
// charged to the file it bound, or while unborn as one ordinary file of its
// reserved size. The audit compares this recount with the running totals.
func sumProbeExposure(budget *ProbeArtifactBudget) probeExposureTotals {
	var totals probeExposureTotals
	charged := map[string][]ProbeArtifactClaim{}
	for path := range budget.held {
		charged[path] = nil
	}
	for id, claim := range budget.claims {
		path := claim.Path
		if budget.snapshotBaseline[id] != nil {
			if path = budget.snapshotBirth[id]; path == "" {
				totals.charge(claim.MaxFinalBytes, false)
				continue
			}
		}
		charged[path] = append(charged[path], claim)
	}
	for path, claims := range charged {
		held, present := budget.held[path]
		totals.chargePath(held, present, claims)
	}
	return totals
}

// chargePath is the one pricing step for a path, shared by the recount and
// the running totals: exposure is the maximum of the measured high-water and
// every claim charged there, and finalizer class when any of them is.
func (totals *probeExposureTotals) chargePath(held uint64, present bool, claims []ProbeArtifactClaim) {
	finalizer := false
	for _, claim := range claims {
		held, present = max(held, claim.MaxFinalBytes), true
		finalizer = finalizer || claim.Class == probeArtifactFinalizer
	}
	if present {
		totals.charge(held, finalizer)
	}
}

// charge adds one file of size bytes to its partition.
func (totals *probeExposureTotals) charge(size uint64, finalizer bool) {
	if finalizer {
		totals.FinalizerFiles++
		totals.FinalizerBytes += size
	} else {
		totals.OrdinaryFiles++
		totals.OrdinaryBytes += size
	}
}

// probeOverlay stages one call's writes to a budget map. Reads see the staged
// value; merge applies the writes only after every check of the call has
// passed, so a refused call leaves the map as it was without copying it.
type probeOverlay[K comparable, V any] struct {
	base    map[K]V
	written map[K]V
	removed map[K]bool
}

func stageProbeMap[K comparable, V any](base map[K]V) *probeOverlay[K, V] {
	return &probeOverlay[K, V]{base: base, written: map[K]V{}, removed: map[K]bool{}}
}

// at reads the staged value, or with staged false the value before this call.
func (o *probeOverlay[K, V]) at(key K, staged bool) (V, bool) {
	if staged {
		if value, ok := o.written[key]; ok {
			return value, true
		}
		if o.removed[key] {
			var zero V
			return zero, false
		}
	}
	value, ok := o.base[key]
	return value, ok
}

func (o *probeOverlay[K, V]) get(key K) (V, bool) { return o.at(key, true) }

func (o *probeOverlay[K, V]) set(key K, value V) {
	delete(o.removed, key)
	o.written[key] = value
}

func (o *probeOverlay[K, V]) remove(key K) {
	delete(o.written, key)
	o.removed[key] = true
}

func (o *probeOverlay[K, V]) touched() []K {
	keys := make([]K, 0, len(o.written)+len(o.removed))
	for key := range o.written {
		keys = append(keys, key)
	}
	for key := range o.removed {
		keys = append(keys, key)
	}
	return keys
}

func (o *probeOverlay[K, V]) merge() {
	for key := range o.removed {
		delete(o.base, key)
	}
	for key, value := range o.written {
		o.base[key] = value
	}
	clear(o.removed)
	clear(o.written)
}

// probeStaging is one call's staged change to the budget maps. Its exposure
// helpers price only what the call touched, before and after, so the running
// totals move by a delta instead of a full recount.
type probeStaging struct {
	budget    *ProbeArtifactBudget
	claims    *probeOverlay[string, ProbeArtifactClaim]
	active    *probeOverlay[string, bool]
	observed  *probeOverlay[string, probeObservation]
	held      *probeOverlay[string, uint64]
	baselines *probeOverlay[string, map[string]os.FileInfo]
	births    *probeOverlay[string, string]
	appended  *probeOverlay[string, probeAppendRecord]
}

func stageProbeBudget(budget *ProbeArtifactBudget) *probeStaging {
	return &probeStaging{budget: budget, claims: stageProbeMap(budget.claims), active: stageProbeMap(budget.active), observed: stageProbeMap(budget.observed), held: stageProbeMap(budget.held), baselines: stageProbeMap(budget.snapshotBaseline), births: stageProbeMap(budget.snapshotBirth), appended: stageProbeMap(budget.appended)}
}

// exposureKey is the path a claim is charged to: its own path, or for a
// snapshot claim the file it bound, unborn while there is none.
func (s *probeStaging) exposureKey(id string, staged bool) (path string, unborn, ok bool) {
	claim, ok := s.claims.at(id, staged)
	if !ok {
		return "", false, false
	}
	if baseline, _ := s.baselines.at(id, staged); baseline != nil {
		birth, _ := s.births.at(id, staged)
		return birth, birth == "", true
	}
	return claim.Path, false, true
}

func (s *probeStaging) touchedIDs() map[string]bool {
	ids := map[string]bool{}
	for _, keys := range [][]string{s.claims.touched(), s.baselines.touched(), s.births.touched()} {
		for _, id := range keys {
			ids[id] = true
		}
	}
	return ids
}

// claimsAt lists the claims charged to path, before or after this call.
func (s *probeStaging) claimsAt(path string, staged bool) []string {
	touched := map[string]bool{}
	if staged {
		touched = s.touchedIDs()
	}
	var ids []string
	for id := range s.budget.pathClaims[path] {
		if !touched[id] {
			ids = append(ids, id)
		}
	}
	for id := range touched {
		if key, unborn, ok := s.exposureKey(id, true); ok && !unborn && key == path {
			ids = append(ids, id)
		}
	}
	return ids
}

// exposure prices the given paths and unborn snapshot claims, before or after
// this call, by the rules of sumProbeExposure.
func (s *probeStaging) exposure(paths, ids map[string]bool, staged bool) probeExposureTotals {
	var totals probeExposureTotals
	for path := range paths {
		held, present := s.held.at(path, staged)
		var claims []ProbeArtifactClaim
		for _, id := range s.claimsAt(path, staged) {
			claim, _ := s.claims.at(id, staged)
			claims = append(claims, claim)
		}
		totals.chargePath(held, present, claims)
	}
	for id := range ids {
		if _, unborn, ok := s.exposureKey(id, staged); ok && unborn {
			claim, _ := s.claims.at(id, staged)
			totals.charge(claim.MaxFinalBytes, false)
		}
	}
	return totals
}

// totals is the running totals with this call's staged changes applied.
func (s *probeStaging) totals() probeExposureTotals {
	ids := s.touchedIDs()
	paths := map[string]bool{}
	for _, path := range s.held.touched() {
		paths[path] = true
	}
	for id := range ids {
		for _, staged := range []bool{false, true} {
			if key, unborn, ok := s.exposureKey(id, staged); ok && !unborn {
				paths[key] = true
			}
		}
	}
	before, after, totals := s.exposure(paths, ids, false), s.exposure(paths, ids, true), s.budget.totals
	// Unsigned wraparound cancels: every subtracted share was once added.
	totals.OrdinaryFiles += after.OrdinaryFiles - before.OrdinaryFiles
	totals.OrdinaryBytes += after.OrdinaryBytes - before.OrdinaryBytes
	totals.FinalizerFiles += after.FinalizerFiles - before.FinalizerFiles
	totals.FinalizerBytes += after.FinalizerBytes - before.FinalizerBytes
	return totals
}

// merge applies the staged maps, the totals and the path index to the budget
// and leaves the staging empty, so the call can stage its next phase.
func (s *probeStaging) merge() {
	s.budget.totals = s.totals()
	ids := s.touchedIDs()
	for id := range ids {
		if key, unborn, ok := s.exposureKey(id, false); ok && !unborn {
			delete(s.budget.pathClaims[key], id)
			if len(s.budget.pathClaims[key]) == 0 {
				delete(s.budget.pathClaims, key)
			}
		}
	}
	s.claims.merge()
	s.active.merge()
	s.observed.merge()
	s.held.merge()
	s.baselines.merge()
	s.births.merge()
	s.appended.merge()
	for id := range ids {
		if key, unborn, ok := s.exposureKey(id, false); ok && !unborn {
			if s.budget.pathClaims[key] == nil {
				s.budget.pathClaims[key] = map[string]bool{}
			}
			s.budget.pathClaims[key][id] = true
		}
	}
}
