package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// Two bounded process cmdlines can expand under JSON escaping. Stop records do
// not contain image/UI payloads; this ceiling is reserved per finalizer output.
const probeFinalizerArtifactBytes uint64 = 16 << 20

// PCSX2 2.8.2 Vulkan appends shader/index records and truncates pipeline data
// in place. Invalid-cache deletion/recreation does not retain inode authority.
var probeVulkanCacheFiles = [...]string{"vulkan_shaders.bin", "vulkan_shaders.idx", "vulkan_pipelines.bin"}

// PCSX2 2.8.2 rewrites one fixed-width row for the one game in this fresh profile.
const probePlaytimeFile = "playtime.dat"
const probePlaytimeRowBytes = 75

// Inventory admits shared reads. Linux snapshot cleanup uses owner and link count
// within its private parent. Windows also rejects foreign write grants on the file.
type probeFileAccess uint8

const (
	probeOwnerAndLinks probeFileAccess = iota
	probeLinkCount
	probeNoForeignWrites
	probePrivateFile
	probePrivateDirectory
	probeLinuxSystemFile
)

type ProbeArtifactAction uint8

const (
	probeArtifactReserve ProbeArtifactAction = iota
	probeArtifactCommit
	probeArtifactRelease
	probeArtifactRotate
)

type ProbeArtifactClass uint8

const (
	probeArtifactNormal ProbeArtifactClass = iota
	probeArtifactFinalizer
	probeArtifactNative
)

type ProbeArtifactClaim struct {
	ID, Path       string
	MaxFinalBytes  uint64
	Class          ProbeArtifactClass
	ExpectedSHA256 string
	ExpectedInfo   os.FileInfo
	// An append commit names the range it wrote: AppendPrior is the file as the
	// writer verified it before appending, ExpectedSHA256 hashes only the
	// bytes from AppendedFrom, and FullSHA256 is the writer's running hash of
	// the whole file, which the audit checks.
	AppendedFrom int64
	AppendPrior  probeObservation
	FullSHA256   string
}

// probeAppendRecord is the last committed state of an append file.
type probeAppendRecord struct {
	state      probeObservation
	fullSHA256 string
	// unobserved counts the full audits in a row whose observation failed.
	unobserved int
}

// probeAppendUnobservedAudits is how many full audits in a row may fail to
// observe an append file before it is refused.
const probeAppendUnobservedAudits = 3

// ProbeArtifactBudget is owned by the serialized lifecycle, never by a writer.
// Finalizer capacity stays unavailable to ordinary work even after finalization.
// NativeFiles grants mutation only to exact names; a nil pin admits a future file
// only after a named reservation, and its first observed inode becomes the pin.
// SnapshotRoots admits one unknown-name birth per claim, not a directory quota.
// Inventory refuses more than 1<<20 files or min(MaxFiles, 1<<20) distinct
// directories, including empty directories. These are proof limits, not usage.
// Exact registered native sockets count as one file with zero payload bytes;
// Commit never reads a socket. Finalizer-only actions can use their partition
// after ordinary overage, which stays recorded and blocks ordinary actions.
// This is cooperative accounting, not a kernel quota against native writers.
type ProbeArtifactBudget struct {
	MaxFiles, MaxBytes, FinalizerFiles, FinalizerBytes uint64
	Roots, NativeFiles, SnapshotRoots                  map[string]os.FileInfo
	NativeSettings                                     *ProbeNativeSettings
	claims                                             map[string]ProbeArtifactClaim
	active                                             map[string]bool
	observed                                           map[string]probeObservation
	held                                               map[string]uint64
	snapshotBaseline                                   map[string]map[string]os.FileInfo
	snapshotBirth                                      map[string]string
	appended                                           map[string]probeAppendRecord
	ordinaryExceeded                                   bool
	finalizing                                         bool
	// RunRoot is the folder where every name needs a claim, except under
	// ProfileTree and the SnapshotRoots, where the emulator writes; empty turns
	// that rule off. Baseline names what existed before the budget (the first
	// walk adds everything it finds). AuditPeriod spaces the full walks; zero
	// makes every call one.
	RunRoot, ProfileTree string
	Baseline             map[string]bool
	AuditPeriod          time.Duration
	nextAudit            time.Time
	audits, forcedAudits int
	longestAudit         time.Duration
	nextStampCheck       time.Time
	// stamps are the listed folders as last listed; pathClaims indexes claim
	// IDs by the path they are charged to; totals is the running exposure.
	stamps          map[string]probeObservation
	pathClaims      map[string]map[string]bool
	totals          probeExposureTotals
	refused         map[string]*probeArtifactRefusal
	pendingRefusals []*probeArtifactRefusal
}

// probeStampCheckPeriod spaces the folder stamp checks of scoped calls. It is
// shorter than any input settle, so a lifecycle step still sees native growth
// written while its input was held.
const probeStampCheckPeriod = 50 * time.Millisecond

var probeArtifactFinalSettingsAckHook func()

// accountProbeArtifacts inventories only pinned private roots and exact native
// files. Exposure is the per-path maximum of observed bytes and reserved final
// bytes, including files whose disappearance has not been acknowledged. Commit
// requires the caller's writer AND parent-directory durability acknowledgment;
// ExpectedInfo and SHA256 add stable readback, never manufacture that authority.
// A native claim at an exact SnapshotRoot reserves one additional unknown file
// above a pinned baseline. Commit explicitly binds its ID to the new child using
// writer-provided identity/hash. Release instead requires the directory pin and
// caller's completed unlink/directory-sync (or owned-writer-exit) acknowledgment,
// with the baseline restored. Failed/uncertain actions retain reservations.
//
// Scope. decideProbeAudit chooses between a full walk (the audit), which lists
// every root recursively, and a scoped call, which lists the snapshot roots
// and the armed settings folder, inspects the exact native files and claimed
// paths, and lists a claim's folder only when that folder's stamp changed. A
// new name in any known folder therefore forces an audit within the stamp
// check period; an in-place edit of an existing file is found at the next
// audit at the latest. The audit also recounts the running totals and
// rehashes the append files.
//
// Refusals. A shape refusal or an unclaimed name is charged and recorded as
// refused: admitted from then on and queued once for the lifecycle's
// go-artifact-refusal event. It fails only a call that acts on that path (a
// claim of the call or a native file); any other call goes on.
func accountProbeArtifacts(budget *ProbeArtifactBudget, action ProbeArtifactAction, claims []ProbeArtifactClaim) error {
	if budget == nil || budget.MaxFiles == 0 || budget.MaxBytes == 0 || budget.FinalizerFiles > budget.MaxFiles || budget.FinalizerBytes > budget.MaxBytes || len(budget.Roots) == 0 {
		return fmt.Errorf("artifact budget requires owned roots and valid file/byte partitions")
	}
	switch action {
	case probeArtifactReserve, probeArtifactCommit, probeArtifactRelease, probeArtifactRotate:
	default:
		return fmt.Errorf("unsupported artifact accounting action")
	}
	initializeProbeBudget(budget)
	finalizerOnly := len(claims) != 0
	for _, claim := range claims {
		if claim.Class != probeArtifactFinalizer {
			finalizerOnly = false
		}
	}
	nativeFiles := maps.Clone(budget.NativeFiles)
	nativeRetirement := false
	rotationSource, rotationArchive := "", ""
	var rotationHighWater uint64
	requested, requestedClaims := action, claims // Rotation rewrites both below.
	if action == probeArtifactRotate {
		// The caller completed no-replace rename and parent sync after owned
		// writer disposal. Commit independently hashes the immutable archive.
		if len(claims) != 2 {
			return fmt.Errorf("artifact rotation requires its source and reserved archive")
		}
		source, archive := claims[0], claims[1]
		prior, sourceExists := budget.claims[source.ID]
		destination, archiveExists := budget.claims[archive.ID]
		pin := nativeFiles[source.Path]
		parent := filepath.Dir(source.Path)
		if !sourceExists || !budget.active[source.ID] || source.ID != "native:"+source.Path || prior.Path != source.Path || prior.Class != probeArtifactNative || source.Class != probeArtifactNative || source.MaxFinalBytes != prior.MaxFinalBytes {
			return fmt.Errorf("artifact rotation lacks its exact active native reservation")
		}
		if pin == nil || !pin.Mode().IsRegular() || source.ExpectedInfo == nil || !os.SameFile(pin, source.ExpectedInfo) {
			return fmt.Errorf("artifact rotation lacks its saved native inode")
		}
		if !archiveExists || !budget.active[archive.ID] || archive.ID != "artifact:"+archive.Path || destination.Path != archive.Path || destination.Class != probeArtifactNormal || archive.Class != probeArtifactNormal || parent != filepath.Dir(archive.Path) || source.Path == archive.Path || budget.Roots[parent] == nil {
			return fmt.Errorf("artifact rotation lacks its reserved same-parent immutable archive")
		}
		if archive.ExpectedInfo == nil || !archive.ExpectedInfo.Mode().IsRegular() || !os.SameFile(source.ExpectedInfo, archive.ExpectedInfo) || archive.ExpectedInfo.Size() < 0 {
			return fmt.Errorf("artifact rotation archive is not its renamed inode")
		}
		if _, err := os.Lstat(source.Path); !os.IsNotExist(err) {
			return fmt.Errorf("artifact rotation cannot prove the old name absent")
		}
		rotationSource, rotationArchive = source.Path, archive.Path
		rotationHighWater = max(budget.held[source.Path], uint64(archive.ExpectedInfo.Size()))
		if destination.MaxFinalBytes < rotationHighWater {
			return fmt.Errorf("artifact rotation archive did not reserve measured high-water")
		}
		nativeFiles[source.Path] = nil
		// Reuse exact writer digest/readback commit. The live reservation stays
		// active, but its next birth becomes authoritative only at final commit.
		action, claims = probeArtifactCommit, claims[1:]
	}
	for root, pin := range budget.SnapshotRoots {
		if prior, ok := budget.Roots[root]; ok && (pin == nil || prior == nil || !os.SameFile(prior, pin)) {
			return fmt.Errorf("artifact snapshot root pin differs: %s", root)
		}
	}
	settingsPath := ""
	if settings := budget.NativeSettings; settings != nil {
		if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
			return fmt.Errorf("native settings handoff requires the Linux Flatpak or native Windows PCSX2")
		}
		reserved := budget.active[settings.Prepared.ID] && budget.claims[settings.Prepared.ID].MaxFinalBytes == 1<<20
		for _, claim := range claims {
			if action == probeArtifactReserve && claim.ID == settings.Prepared.ID && claim.Path == settings.Prepared.Path && claim.MaxFinalBytes == 1<<20 {
				reserved = true
			}
		}
		if settings.Armed || reserved {
			settingsPath = settings.Prepared.Path
		}
	}
	dirs, files := scopeProbeInventory(budget, claims, nativeFiles, settingsPath)
	full := decideProbeAudit(budget, requested, requestedClaims, dirs)
	started := time.Now()
	if full {
		dirs, files = nil, nil
		if sum := sumProbeExposure(budget); sum != budget.totals {
			return fmt.Errorf("artifact exposure totals drifted: running %+v, recount %+v", budget.totals, sum)
		}
		for root := range budget.Roots {
			dirs = append(dirs, root)
		}
		for root := range budget.SnapshotRoots {
			dirs = append(dirs, root)
		}
	}
	inventory, err := inventoryProbeArtifacts(budget, dirs, files, full, settingsPath)
	current, visited, settingsTemp := inventory.current, inventory.visited, inventory.settingsTemp
	// One staging serves the call. Discovery (measured growth, observation and
	// snapshot births) is merged before the action; an earlier return still
	// keeps the settings files' growth, as a refused native save used real bytes.
	// Action changes are merged only when the whole call passes.
	s := stageProbeBudget(budget)
	discovered := false
	defer func() {
		if !discovered {
			s.merge()
		}
	}()
	refusals := inventory.refusals
	grow := func(path string) {
		info := current[path]
		if info == nil {
			return
		}
		size := uint64(info.Size())
		if info.Mode()&os.ModeSocket != 0 {
			size = 0
		}
		if prior, ok := s.held.get(path); !ok || size > prior {
			s.held.set(path, size)
		}
	}
	grow(settingsTemp)
	grow(settingsPath)
	if err != nil {
		budget.recordRefusals(refusals)
		return err
	}
	// A folder whose change time cannot be read is never stamped: the first
	// walk refuses a run root on a volume without change times (not NTFS).
	stamps := map[string]probeObservation{}
	for directory, info := range inventory.listed {
		stamp, err := observeProbeState(directory, info, probeObserveScan)
		if err != nil {
			return err
		}
		stamps[directory] = stamp
	}
	if full {
		if budget.stamps == nil && budget.RunRoot != "" {
			// The first walk names what existed before the budget.
			for _, seen := range []map[string]os.FileInfo{current, inventory.listed} {
				for path := range seen {
					budget.Baseline[path] = true
				}
			}
		}
		budget.stamps = stamps
		budget.audits++
		budget.nextAudit = time.Now().Add(budget.AuditPeriod)
		refusals = append(refusals, auditProbeAppendFiles(budget, current)...)
		budget.longestAudit = max(budget.longestAudit, time.Since(started))
	} else {
		maps.Copy(budget.stamps, stamps)
	}
	for path, pin := range nativeFiles {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return fmt.Errorf("native artifact requires a canonical exact path")
		}
		if !probeUnderRoots(budget, path) {
			return fmt.Errorf("native artifact is outside owned roots: %s", path)
		}
		info := current[path]
		if info == nil {
			if pin != nil {
				if action != probeArtifactRelease || len(claims) != 1 {
					return fmt.Errorf("pinned native artifact disappeared: %s", path)
				}
				claim := claims[0]
				prior, exists := budget.claims[claim.ID]
				if !exists || !budget.active[claim.ID] || claim.ID != "native:"+path || prior.Path != path || prior.Class != probeArtifactNative || prior.MaxFinalBytes != 0 || claim.Path != path || claim.Class != probeArtifactNative || claim.MaxFinalBytes != 0 || pin.Mode()&os.ModeSocket == 0 || claim.ExpectedInfo == nil || !os.SameFile(pin, claim.ExpectedInfo) {
					return fmt.Errorf("native socket retirement lacks its exact outstanding inode claim: %s", path)
				}
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					return fmt.Errorf("native socket retirement cannot prove absence: %s", path)
				}
				delete(nativeFiles, path)
				nativeRetirement = true
			}
			continue
		}
		if pin == nil {
			reserved := false
			for id := range budget.pathClaims[path] {
				if claim := budget.claims[id]; budget.active[id] && claim.Path == path && claim.Class == probeArtifactNative {
					reserved = true
				}
			}
			if !reserved {
				return fmt.Errorf("native artifact appeared without its reservation: %s", path)
			}
		} else if !os.SameFile(pin, info) {
			return fmt.Errorf("native artifact inode changed: %s", path)
		}
	}
	if settingsPath != "" {
		verified, err := validateProbeNativeSettings(budget.NativeSettings, current[settingsPath])
		if err != nil {
			return err
		}
		current[settingsPath] = verified
	}
	for path, info := range current {
		grow(path)
		// The settings file is neither compared nor stored here; every other
		// path is stored, so its state is read once for both.
		prior := budget.observed[path]
		var seen probeObservation
		if path != settingsPath {
			var err error
			if seen, err = observeProbeState(path, info, probeObserveScan); err != nil {
				return err
			}
		}
		if prior.info != nil && budget.refused[path] == nil {
			// A path an active claim may still change is mutable until committed.
			mutable := path == settingsPath || path == settingsTemp
			if _, ok := budget.NativeFiles[path]; ok {
				mutable = true
			}
			for id := range budget.pathClaims[path] {
				mutable = mutable || budget.active[id]
			}
			switch {
			case path == settingsPath:
			case !os.SameFile(prior.info, info):
				refusals = append(refusals, newProbeArtifactRefusal("replaced-inode", "observed artifact inode changed", path, info))
			case !mutable && !probeSameState(prior, seen) && !probeUnchangedContent(budget, path, prior, seen):
				refusals = append(refusals, newProbeArtifactRefusal("changed-immutable", "unreserved immutable artifact changed", path, info))
			}
		}
		// A semantically accepted settings replacement stays provisional until
		// the action and final directory guards succeed.
		if path != settingsPath {
			s.observed.set(path, seen)
		}
	}
	budget.recordRefusals(refusals)
	// Snapshot births are discovered before any action.
	for id, baseline := range budget.snapshotBaseline {
		claim := budget.claims[id]
		fresh := ""
		for path, prior := range baseline {
			info := current[path]
			if info == nil || !os.SameFile(prior, info) || prior.Size() != info.Size() || prior.ModTime() != info.ModTime() {
				return fmt.Errorf("snapshot reservation baseline changed")
			}
		}
		for path := range current {
			if filepath.Dir(path) != claim.Path {
				continue
			}
			if _, old := baseline[path]; old {
				continue
			}
			if fresh != "" || budget.snapshotBirth[id] != "" && budget.snapshotBirth[id] != path {
				return fmt.Errorf("snapshot reservation observed more than one new file")
			}
			fresh = path
		}
		if fresh != "" {
			s.births.set(id, fresh)
		}
	}
	s.merge()
	discovered = true
	// A refusal fails only a call that acts on that path; for any other call
	// the lifecycle's next drain turns the pending refusal into the failure.
	for _, refusal := range refusals {
		_, native := budget.NativeFiles[refusal.Path]
		if native || slices.ContainsFunc(claims, func(claim ProbeArtifactClaim) bool { return claim.Path == refusal.Path }) {
			return refusal
		}
	}
	seenIDs := map[string]bool{}
	for _, claim := range claims {
		if claim.ID == "" || seenIDs[claim.ID] || !filepath.IsAbs(claim.Path) || filepath.Clean(claim.Path) != claim.Path || claim.Class > probeArtifactNative || claim.MaxFinalBytes > budget.MaxBytes {
			return fmt.Errorf("artifact claim requires a unique ID, canonical path and bounded class/size")
		}
		seenIDs[claim.ID] = true
		_, snapshot := budget.SnapshotRoots[claim.Path]
		if snapshot && claim.Class != probeArtifactNative || !probeUnderRoots(budget, claim.Path) && !snapshot {
			return fmt.Errorf("artifact claim is outside its admitted owned namespace")
		}
		prior, exists := s.claims.get(claim.ID)
		baseline, _ := s.baselines.get(claim.ID)
		birth, _ := s.births.get(claim.ID)
		conversion := exists && baseline != nil && action == probeArtifactCommit && filepath.Dir(claim.Path) == prior.Path && birth == claim.Path
		if exists && (prior.Class != claim.Class || prior.Path != claim.Path && !conversion) {
			return fmt.Errorf("artifact claim ID changed its path or class")
		}
		// Other claims on the same path: those charged there, and snapshot
		// claims, which are charged to their births.
		others := s.claimsAt(claim.Path, true)
		for id := range budget.snapshotBaseline {
			others = append(others, id)
		}
		for _, id := range s.baselines.touched() {
			others = append(others, id)
		}
		for _, id := range others {
			if other, ok := s.claims.get(id); ok && id != claim.ID && other.Path == claim.Path && (other.Class != claim.Class || snapshot) {
				return fmt.Errorf("artifact path has conflicting classes or snapshot claims")
			}
		}
		if !snapshot {
			parent := filepath.Dir(claim.Path)
			for {
				if _, admitted := visited[parent]; admitted {
					break
				}
				if info, err := os.Lstat(parent); err == nil || !os.IsNotExist(err) || info != nil {
					return fmt.Errorf("artifact parent is not an inventoried owned directory")
				}
				next := filepath.Dir(parent)
				if next == parent {
					return fmt.Errorf("artifact parent escapes owned directories")
				}
				parent = next
			}
		}
		active, _ := s.active.get(claim.ID)
		switch action {
		case probeArtifactReserve:
			if claim.Class == probeArtifactNative && !snapshot {
				if _, admitted := budget.NativeFiles[claim.Path]; !admitted {
					return fmt.Errorf("mutable artifact class requires an exact native-file grant")
				}
			}
			if info := current[claim.Path]; info != nil && claim.ExpectedInfo != nil && !os.SameFile(info, claim.ExpectedInfo) {
				return fmt.Errorf("artifact reservation expected inode differs")
			}
			if exists {
				claim.MaxFinalBytes = max(prior.MaxFinalBytes, claim.MaxFinalBytes)
			}
			if snapshot && !exists {
				baseline := map[string]os.FileInfo{}
				for path, info := range current {
					if filepath.Dir(path) == claim.Path {
						baseline[path] = info
					}
				}
				s.baselines.set(claim.ID, baseline)
			}
			s.claims.set(claim.ID, claim)
			s.active.set(claim.ID, true)
		case probeArtifactCommit:
			if !exists || !active || snapshot || baseline != nil && !conversion {
				return fmt.Errorf("artifact commit requires its active exact-file reservation")
			}
			info := current[claim.Path]
			digest, err := hex.DecodeString(claim.ExpectedSHA256)
			if info == nil || !info.Mode().IsRegular() || claim.ExpectedInfo == nil || !os.SameFile(info, claim.ExpectedInfo) || info.Size() != claim.ExpectedInfo.Size() || info.ModTime() != claim.ExpectedInfo.ModTime() || uint64(info.Size()) > prior.MaxFinalBytes || err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != claim.ExpectedSHA256 {
				return fmt.Errorf("artifact commit lacks its writer identity/hash or exceeds reservation")
			}
			// An append commit hashes only its range, and only when the writer's
			// pre-append facts are exactly the last committed state; any other
			// append commit rehashes the whole file against the running hash.
			from, expected := int64(0), claim.ExpectedSHA256
			if claim.AppendPrior.info != nil {
				last, recorded := s.appended.get(claim.Path)
				if recorded && probeSameState(last.state, claim.AppendPrior) && os.SameFile(claim.AppendPrior.info, info) && claim.AppendPrior.info.Size() == claim.AppendedFrom {
					from = claim.AppendedFrom
				} else {
					expected = claim.FullSHA256
				}
			}
			read, after, err := hashProbeFile(claim.Path, from, info)
			if err != nil {
				return fmt.Errorf("artifact commit: %w", err)
			}
			pathAfter, pathErr := os.Lstat(claim.Path)
			if pathErr != nil || !os.SameFile(info, after) || !os.SameFile(info, pathAfter) || info.Size() != after.Size() || info.ModTime() != after.ModTime() || after.Size() != pathAfter.Size() || after.ModTime() != pathAfter.ModTime() || read != expected {
				return fmt.Errorf("artifact commit stable readback differs")
			}
			if claim.FullSHA256 != "" {
				state, err := observeProbeState(claim.Path, info, probeObserveHot)
				if err != nil {
					return err
				}
				s.appended.set(claim.Path, probeAppendRecord{state: state, fullSHA256: claim.FullSHA256})
			}
			claim.MaxFinalBytes = uint64(info.Size())
			s.claims.set(claim.ID, claim)
			s.active.set(claim.ID, false)
			s.held.set(claim.Path, uint64(info.Size()))
			s.baselines.remove(claim.ID)
			s.births.remove(claim.ID)
		case probeArtifactRelease:
			if !exists {
				return fmt.Errorf("artifact release requires its outstanding claim")
			}
			if !snapshot && claim.Class == probeArtifactNative && claim.ExpectedInfo != nil && claim.ExpectedInfo.Mode()&os.ModeSocket != 0 && !nativeRetirement {
				return fmt.Errorf("native socket retirement requires its pinned inode")
			}
			if snapshot {
				if claim.ExpectedInfo == nil || !os.SameFile(claim.ExpectedInfo, budget.SnapshotRoots[claim.Path]) {
					return fmt.Errorf("snapshot release requires its acknowledged directory identity")
				}
				for path := range current {
					if filepath.Dir(path) == claim.Path {
						if _, old := baseline[path]; !old {
							return fmt.Errorf("snapshot release has an unremoved new file")
						}
					}
				}
				if birth != "" {
					s.held.remove(birth)
					s.observed.remove(birth)
				}
			} else {
				if _, err := os.Lstat(claim.Path); !os.IsNotExist(err) {
					return fmt.Errorf("artifact release cannot prove absence")
				}
				s.held.remove(claim.Path)
				s.observed.remove(claim.Path)
			}
			s.claims.remove(claim.ID)
			s.active.remove(claim.ID)
			s.baselines.remove(claim.ID)
			s.births.remove(claim.ID)
		}
	}
	if rotationSource != "" {
		archiveHeld, _ := s.held.get(rotationArchive)
		s.held.set(rotationArchive, max(archiveHeld, rotationHighWater))
		s.held.remove(rotationSource)
		s.observed.remove(rotationSource)
		live, _ := s.claims.get("native:" + rotationSource)
		live.ExpectedInfo, live.ExpectedSHA256 = nil, ""
		s.claims.set(live.ID, live)
	}
	decision := s.totals()
	if settingsTemp != "" {
		// Its live exposure is charged to the one-MiB slot below instead.
		share := s.exposure(map[string]bool{settingsTemp: true}, nil, true)
		decision.OrdinaryFiles -= share.OrdinaryFiles
		decision.OrdinaryBytes -= share.OrdinaryBytes
	}
	if settingsPath != "" {
		// Reserve the maximum two-file save overlap before the writer starts.
		// Destination capacity belongs to its existing exact-file reservation.
		claim, present := s.claims.get(budget.NativeSettings.Prepared.ID)
		if active, _ := s.active.get(claim.ID); !present || !active || claim.Path != settingsPath || claim.Class != probeArtifactNormal || claim.MaxFinalBytes != 1<<20 {
			return fmt.Errorf("native settings lack their exact destination reservation")
		}
		if budget.MaxBytes-budget.FinalizerBytes < 1<<20 {
			return fmt.Errorf("native settings temporary slot exceeds ordinary capacity")
		}
		decision.OrdinaryFiles++
		decision.OrdinaryBytes += 1 << 20
	}
	if decision.FinalizerBytes > budget.FinalizerBytes {
		return fmt.Errorf("artifact finalizer byte capacity exceeded")
	}
	if decision.FinalizerFiles > budget.FinalizerFiles {
		return fmt.Errorf("artifact finalizer file capacity exceeded")
	}
	// The sums are unclamped; ordinary overage stays latched for the run.
	if decision.OrdinaryBytes > budget.MaxBytes-budget.FinalizerBytes || decision.OrdinaryFiles > budget.MaxFiles-budget.FinalizerFiles {
		budget.ordinaryExceeded = true
	}
	if budget.ordinaryExceeded && !finalizerOnly && !(nativeRetirement && budget.finalizing) {
		return fmt.Errorf("artifact ordinary capacity exceeded; only reserved finalization remains available")
	}
	for directory, prior := range visited {
		info, err := os.Lstat(directory)
		resolved, resolveErr := filepath.EvalSymlinks(directory)
		if err != nil || resolveErr != nil || resolved != directory || !info.IsDir() || !os.SameFile(prior, info) || prior.Mode() != info.Mode() {
			return fmt.Errorf("artifact directory authority changed during accounting: %s", directory)
		}
		access := probeNoForeignWrites
		if _, privateRoot := probeArtifactRoot(budget, directory); privateRoot {
			access = probePrivateDirectory
		}
		if _, _, _, err := probeFileAuthority(directory, info, access); err != nil {
			return fmt.Errorf("artifact directory owner changed during accounting: %s", directory)
		}
	}
	if settingsPath != "" {
		if probeArtifactFinalSettingsAckHook != nil {
			probeArtifactFinalSettingsAckHook()
		}
		var info os.FileInfo
		for attempt := 0; attempt < 2; attempt++ {
			fresh, err := os.Lstat(settingsPath)
			if err != nil {
				return fmt.Errorf("native settings changed before accounting acknowledgment")
			}
			info, err = validateProbeNativeSettings(budget.NativeSettings, fresh)
			if err == nil {
				break
			}
			if attempt != 0 || !strings.Contains(err.Error(), "identities differ") && !strings.Contains(err.Error(), "stable readback differs") {
				return err
			}
		}
		current[settingsPath] = info
		state, err := observeProbeState(settingsPath, info, probeObserveHot)
		if err != nil {
			return err
		}
		s.observed.set(settingsPath, state)
		settingsHeld, _ := s.held.get(settingsPath)
		s.held.set(settingsPath, max(settingsHeld, uint64(info.Size())))
		if settingsTemp != "" {
			info, err := os.Lstat(settingsTemp)
			if err != nil || !os.SameFile(current[settingsTemp], info) || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > 1<<20 {
				return fmt.Errorf("native settings staging identity changed before acknowledgment")
			}
			_, links, _, ownerErr := probeFileAuthority(settingsTemp, info, probePrivateFile)
			if ownerErr != nil || links != 1 {
				return fmt.Errorf("native settings staging ownership changed before acknowledgment")
			}
			state, err := observeProbeState(settingsTemp, info, probeObserveHot)
			if err != nil {
				return err
			}
			s.observed.set(settingsTemp, state)
			tempHeld, _ := s.held.get(settingsTemp)
			s.held.set(settingsTemp, max(tempHeld, uint64(info.Size())))
		}
		parent, err := os.Lstat(filepath.Dir(settingsPath))
		if err != nil || !os.SameFile(budget.NativeSettings.Parent, parent) || !parent.IsDir() {
			return fmt.Errorf("native settings parent changed before acknowledgment")
		}
		if _, _, _, err := probeFileAuthority(filepath.Dir(settingsPath), parent, probePrivateDirectory); err != nil {
			return fmt.Errorf("native settings parent owner changed before acknowledgment")
		}
	}
	if rotationSource != "" {
		if _, err := os.Lstat(rotationSource); !os.IsNotExist(err) {
			return fmt.Errorf("artifact rotation old name changed before acknowledgment")
		}
		info, err := os.Lstat(rotationArchive)
		prior := current[rotationArchive]
		if err != nil || prior == nil || !os.SameFile(prior, info) || prior.Size() != info.Size() || prior.ModTime() != info.ModTime() || prior.Mode() != info.Mode() {
			return fmt.Errorf("artifact rotation archive changed before acknowledgment")
		}
		_, links, _, ownerErr := probeFileAuthority(rotationArchive, info, probeNoForeignWrites)
		if ownerErr != nil || links != 1 {
			return fmt.Errorf("artifact rotation archive ownership changed before acknowledgment")
		}
	}
	s.merge()
	budget.NativeFiles = nativeFiles
	for path, pin := range budget.NativeFiles {
		if pin == nil && current[path] != nil {
			budget.NativeFiles[path] = current[path]
		}
	}
	return nil
}

// initializeProbeBudget allocates the budget maps on first use, so staged
// writes can merge into them, and builds the path index and running totals
// from whatever the maps already hold.
func initializeProbeBudget(budget *ProbeArtifactBudget) {
	if budget.pathClaims != nil {
		return
	}
	if budget.observed == nil {
		budget.observed = map[string]probeObservation{}
	}
	if budget.claims == nil {
		budget.claims = map[string]ProbeArtifactClaim{}
	}
	if budget.active == nil {
		budget.active = map[string]bool{}
	}
	if budget.held == nil {
		budget.held = map[string]uint64{}
	}
	if budget.snapshotBaseline == nil {
		budget.snapshotBaseline = map[string]map[string]os.FileInfo{}
	}
	if budget.snapshotBirth == nil {
		budget.snapshotBirth = map[string]string{}
	}
	if budget.appended == nil {
		budget.appended = map[string]probeAppendRecord{}
	}
	if budget.Baseline == nil {
		budget.Baseline = map[string]bool{}
	}
	if budget.NativeFiles == nil {
		budget.NativeFiles = map[string]os.FileInfo{}
	}
	budget.refused = map[string]*probeArtifactRefusal{}
	budget.pathClaims = map[string]map[string]bool{}
	for id, claim := range budget.claims {
		path := claim.Path
		if budget.snapshotBaseline[id] != nil {
			if path = budget.snapshotBirth[id]; path == "" {
				continue
			}
		}
		if budget.pathClaims[path] == nil {
			budget.pathClaims[path] = map[string]bool{}
		}
		budget.pathClaims[path][id] = true
	}
	budget.totals = sumProbeExposure(budget)
}

// scopeProbeInventory picks what a scoped call walks: the snapshot roots and
// the armed settings folder are listed, exact native files and claimed paths
// are inspected, and a claim's folder is listed only when it is new or its
// stamp changed (or when the claim's own folder does not exist yet, its
// nearest existing ancestor).
func scopeProbeInventory(budget *ProbeArtifactBudget, claims []ProbeArtifactClaim, nativeFiles map[string]os.FileInfo, settingsPath string) (dirs, files []string) {
	for root := range budget.SnapshotRoots {
		dirs = append(dirs, root)
	}
	if settingsPath != "" {
		dirs = append(dirs, filepath.Dir(settingsPath))
	}
	for path := range nativeFiles {
		files = append(files, path)
	}
	for _, claim := range claims {
		if _, snapshot := budget.SnapshotRoots[claim.Path]; snapshot || !filepath.IsAbs(claim.Path) || filepath.Clean(claim.Path) != claim.Path {
			continue
		}
		directory := filepath.Dir(claim.Path)
		info, err := os.Lstat(directory)
		for err != nil && filepath.Dir(directory) != directory {
			directory = filepath.Dir(directory)
			info, err = os.Lstat(directory)
		}
		if _, root := probeArtifactRoot(budget, directory); !root && !probeUnderRoots(budget, directory) {
			continue // The claim checks refuse it with their own reason.
		}
		if directory == filepath.Dir(claim.Path) {
			files = append(files, claim.Path)
		}
		// An unreadable change time lists the folder again.
		fresh, freshErr := observeProbeState(directory, info, probeObserveHot)
		if stamp := budget.stamps[directory]; err != nil || freshErr != nil || stamp.info == nil || !probeSameState(stamp, fresh) || directory != filepath.Dir(claim.Path) {
			dirs = append(dirs, directory)
		}
	}
	return dirs, files
}

// auditProbeAppendFiles rehashes each append file whose state is still the
// last committed one and compares it with the writer's running hash. A file
// with an append in flight is checked by that append's own commit instead; a
// refused file is not rehashed again.
func auditProbeAppendFiles(budget *ProbeArtifactBudget, current map[string]os.FileInfo) []*probeArtifactRefusal {
	var refusals []*probeArtifactRefusal
	for path, record := range budget.appended {
		info := current[path]
		if budget.refused[path] != nil || info == nil {
			continue
		}
		// An unreadable change time leaves the rehash to the next audit, a few
		// times in a row at most.
		state, err := observeProbeState(path, info, probeObserveScan)
		if err != nil {
			record.unobserved++
			budget.appended[path] = record
			if record.unobserved >= probeAppendUnobservedAudits {
				refusals = append(refusals, newProbeArtifactRefusal("append-unobserved", "append file state unavailable at consecutive audits", path, info))
			}
			continue
		}
		if record.unobserved != 0 {
			record.unobserved = 0
			budget.appended[path] = record
		}
		if !probeSameState(record.state, state) {
			continue
		}
		if digest, _, err := hashProbeFile(path, 0, info); err != nil || digest != record.fullSHA256 {
			refusals = append(refusals, newProbeArtifactRefusal("append-content-changed", "append file differs from its running hash", path, info))
		}
	}
	return refusals
}

// probeUnchangedContent decides a Windows difference in the change time alone
// (same file, size, write time and mode): NTFS moves the change time for
// metadata a scanner or indexer may touch, so there the content is rehashed
// against its committed whole-file hash (the append running hash, or the
// committed writer hash). Elsewhere, or without a committed hash, any
// difference stays an immutable-artifact refusal.
func probeUnchangedContent(budget *ProbeArtifactBudget, path string, prior, seen probeObservation) bool {
	sameButChangeTime := probeObservation{info: seen.info, changeNS: prior.changeNS}
	if runtime.GOOS != "windows" || !probeSameState(prior, sameButChangeTime) {
		return false
	}
	// Any committed whole-file hash of the path is accepted, so the answer does
	// not depend on map order: the append running hash, an append claim's
	// FullSHA256 or a writer claim's ExpectedSHA256.
	want := map[string]bool{}
	if record, appended := budget.appended[path]; appended {
		want[record.fullSHA256] = true
	}
	for id := range budget.pathClaims[path] {
		claim := budget.claims[id]
		switch {
		case claim.Path != path || budget.active[id]:
		case claim.FullSHA256 != "":
			want[claim.FullSHA256] = true
		default:
			want[claim.ExpectedSHA256] = true
		}
	}
	delete(want, "")
	if len(want) == 0 {
		return false
	}
	digest, _, err := hashProbeFile(path, 0, seen.info)
	return err == nil && want[digest]
}

// hashProbeFile hashes path from offset from to the size of want, through a
// no-follow open that must be want's regular inode. It returns the facts
// after the read for the caller's stable-readback checks; a short or long
// read is an error.
func hashProbeFile(path string, from int64, want os.FileInfo) (string, os.FileInfo, error) {
	file, err := openProbeFileAt(nil, path, os.O_RDONLY, 0)
	if err != nil {
		return "", nil, err
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(want, opened) {
		file.Close()
		return "", nil, fmt.Errorf("opened identity differs: %s", path)
	}
	if _, err := file.Seek(from, io.SeekStart); err != nil {
		file.Close()
		return "", nil, fmt.Errorf("range is unavailable: %s", path)
	}
	hash := sha256.New()
	count, readErr := io.Copy(hash, io.LimitReader(file, want.Size()-from+1))
	after, afterErr := file.Stat()
	closeErr := file.Close()
	if readErr != nil || afterErr != nil || closeErr != nil || count != want.Size()-from {
		return "", nil, fmt.Errorf("stable readback differs: %s", path)
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), after, nil
}

// recordRefusals marks each refused path, so it is admitted (and charged by
// the walk) from now on, and queues it once for the lifecycle's
// go-artifact-refusal event. A refused append file leaves the audit rehash.
func (budget *ProbeArtifactBudget) recordRefusals(refusals []*probeArtifactRefusal) {
	for _, refusal := range refusals {
		if budget.refused == nil {
			budget.refused = map[string]*probeArtifactRefusal{}
		}
		if budget.refused[refusal.Path] != nil {
			continue
		}
		budget.refused[refusal.Path] = refusal
		budget.pendingRefusals = append(budget.pendingRefusals, refusal)
		delete(budget.appended, refusal.Path)
	}
}

// decideProbeAudit is the one place that chooses a full walk (the audit) over
// a scoped call: AuditPeriod zero, the first call, a passed deadline (the
// lifecycle also zeroes it at an epoch change and at STOP start), rotation, a
// stop-path native release, or a known folder whose stamp moved. The stamp
// check runs at most every probeStampCheckPeriod and skips the folders this
// call lists anyway (scoped: snapshot roots, the armed settings folder, a
// claim folder that moved), since that listing refreshes their stamps. A
// capture's own snapshot and part-folder changes therefore force no audit.
func decideProbeAudit(budget *ProbeArtifactBudget, action ProbeArtifactAction, claims []ProbeArtifactClaim, scoped []string) bool {
	now := time.Now()
	if budget.AuditPeriod == 0 || budget.stamps == nil || action == probeArtifactRotate || !now.Before(budget.nextAudit) {
		return true
	}
	for _, claim := range claims {
		if _, snapshot := budget.SnapshotRoots[claim.Path]; action == probeArtifactRelease && claim.Class == probeArtifactNative && !snapshot {
			return true // Stop-path socket retirement.
		}
	}
	if now.Before(budget.nextStampCheck) {
		return false
	}
	budget.nextStampCheck = now.Add(probeStampCheckPeriod)
	for directory, stamp := range budget.stamps {
		if slices.Contains(scoped, directory) {
			continue
		}
		info, err := os.Lstat(directory)
		if err != nil {
			budget.forcedAudits++
			return true
		}
		// An unreadable change time forces the audit.
		if fresh, err := observeProbeState(directory, info, probeObserveHot); err != nil || !probeSameState(stamp, fresh) {
			budget.forcedAudits++
			return true
		}
	}
	return false
}
