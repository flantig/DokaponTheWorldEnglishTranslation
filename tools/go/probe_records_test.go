package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"maps"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestProbeRecords builds its artifact budgets with AuditPeriod zero, so every
// accounting call is a full audit and first checks the running exposure totals
// against sumProbeExposure. Its snapshot, rotation and retirement cases are
// therefore the totals coverage for those actions; TestProbeArtifactIncremental
// covers write, reserve, commit and release with a long period.
func TestProbeRecords(t *testing.T) {
	t.Run("unsupported glyph label remains lossless and widget-owned", func(t *testing.T) {
		op2, op3 := uint8(2), uint8(3)
		node, labelA, labelB := uint32(0x100000), uint32(0x100010), uint32(0x100018)
		requests := map[string]ProbeMemoryRequest{
			"g":  {ID: "g", Opcode: &op2, Address: &node},
			"ga": {ID: "ga", Opcode: &op3, Address: &labelA},
			"gb": {ID: "gb", Opcode: &op3, Address: &labelB},
		}
		payloads := map[string][]byte{"ga": {'i', 'c', 'o', 'n', 0xff, 0}, "gb": make([]byte, 8)}
		decoded, err := decodeProbeMemory(requests, payloads, map[string]uint64{"g": uint64(node)}, []ProbeMemoryDecoder{{ID: "g", Kind: "char", Requests: []string{"g", "ga", "gb"}}})
		if err != nil || len(decoded) != 1 || decoded[0].Reason != "native glyph label is not charN" || decoded[0].LabelHex != "69636f6eff" {
			t.Fatal("unsupported glyph label diagnostic differs", decoded, err)
		}
		asset := []byte(`Y:\Graphic\SYSTE`)
		payloads["ga"], payloads["gb"] = asset[:8], asset[8:]
		decoded, err = decodeProbeMemory(requests, payloads, map[string]uint64{"g": uint64(node)}, []ProbeMemoryDecoder{{ID: "g", Kind: "char", Requests: []string{"g", "ga", "gb"}}})
		if err != nil || len(decoded) != 1 || decoded[0].Status != "KNOWN" || decoded[0].Text == nil || *decoded[0].Text != "" || decoded[0].LabelHex != "" {
			t.Fatal("asset label is not a typed non-text decoration", decoded, err)
		}
		payloads["gb"] = []byte(`c\SYSTEM`)
		decoded, err = decodeProbeMemory(requests, payloads, map[string]uint64{"g": uint64(node)}, []ProbeMemoryDecoder{{ID: "g", Kind: "char", Requests: []string{"g", "ga", "gb"}}})
		if err != nil || len(decoded) != 1 || decoded[0].Status != "UNSUPPORTED" {
			t.Fatal("nearby asset label was admitted", decoded, err)
		}
	})
	_, jpegInstallErr := os.Stat(probeJPEGDeployment + "bin/cjpeg")
	testLinuxJPEG := jpegInstallErr == nil
	if jpegInstallErr != nil && !os.IsNotExist(jpegInstallErr) {
		t.Fatal(jpegInstallErr)
	}
	// The private A3 image stays outside git. Both expected JPEGs came independently from Pillow.
	if path := os.Getenv("DOKAPON_TEST_A3_FRAME"); path != "" {
		input, err := readInput(path, 4<<20)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(input)) != "ed23bd15eda0c892e8f8f2fc0f79550cfda1d83ba713a0bf89b1d8888da1a572" {
			t.Fatal("A3 native original differs", err)
		}
		raster, _, err := decodePNG(input, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		normalized, _, facts, err := normalizeProbeFrame(raster)
		if err != nil || facts.NormalizedRGBSHA256 != "eec6c8a47b34d83c24a34fbeb498c6812532ba88e75999803aed5763911f8b9f" {
			t.Fatal("A3 normalized RGB differs", err)
		}
		for quality, expected := range map[int]string{82: "ede793bc89c7c3053cd7f45958b6c6c755f54e26c6ccffac807e017a43c0f08f", 75: "7393b4e9a3ccd113796b8ee34d48cd077272b5aacc8791f38b2466fe3a3bcf6d"} {
			encoded, label, err := probeLinuxJPEG.encode(normalized, quality)
			if err != nil || label != probeLinuxJPEG.Preset || fmt.Sprintf("%x", sha256.Sum256(encoded)) != expected {
				t.Fatalf("A3 independent Pillow Q%d mismatch: %v", quality, err)
			}
		}
		t.Log("A3 native source reproduced both independent Pillow JPEGs")
	}
	for _, fault := range []string{"", "occupied", "wrong-inode", "digest", "overage", "parent", "basename", "closed-parent", "stale-source"} {
		root := t.TempDir()
		_ = os.Chmod(root, 0700)
		parentInfo, _ := os.Lstat(root)
		live, archived := filepath.Join(root, "emulog.txt"), filepath.Join(root, "emulog-epoch-0.txt")
		budget := ProbeArtifactBudget{MaxFiles: 8, MaxBytes: 100, FinalizerFiles: 1, FinalizerBytes: 20, Roots: map[string]os.FileInfo{root: parentInfo}, NativeFiles: map[string]os.FileInfo{live: nil}}
		source := ProbeArtifactClaim{ID: "native:" + live, Path: live, Class: probeArtifactNative, MaxFinalBytes: 20}
		if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{source}); err != nil {
			t.Fatal(err)
		}
		for _, contents := range []string{"old\n", "old\nold\nold\n", "old\n"} {
			if err := os.WriteFile(live, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, nil); err != nil {
				t.Fatal(err)
			}
		}
		if budget.held[live] != 12 {
			t.Fatal("native log truncation lost measured exposure")
		}
		source.ExpectedInfo, _ = os.Lstat(live)
		archive := ProbeArtifactClaim{ID: "artifact:" + archived, Path: archived, Class: probeArtifactNormal, MaxFinalBytes: 12}
		if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{archive}); err != nil {
			t.Fatal(err)
		}
		pins, claims, active := maps.Clone(budget.NativeFiles), maps.Clone(budget.claims), maps.Clone(budget.active)
		parent, err := os.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		oldBase := filepath.Base(live)
		if fault == "occupied" {
			if err := os.WriteFile(archived, []byte("foreign"), 0600); err != nil {
				t.Fatal(err)
			}
		} else if fault == "basename" {
			oldBase = "../emulog.txt"
		} else if fault == "closed-parent" {
			_ = parent.Close()
		}
		expected := source.ExpectedInfo
		if fault == "stale-source" {
			expected = parentInfo
		}
		renameErr := renameProbeArtifact(parent, oldBase, filepath.Base(archived), expected)
		if fault == "occupied" || fault == "basename" || fault == "closed-parent" || fault == "stale-source" {
			_ = parent.Close()
			original, readErr := os.ReadFile(live)
			if renameErr == nil || readErr != nil || string(original) != "old\n" {
				t.Fatal("unsafe no-replace rename admitted", fault, renameErr, readErr)
			}
			if fault == "occupied" {
				foreign, _ := os.ReadFile(archived)
				if string(foreign) != "foreign" {
					t.Fatal("foreign archive overwritten")
				}
			}
			continue
		}
		syncErr, closeErr := parent.Sync(), parent.Close()
		if renameErr != nil || syncErr != nil || closeErr != nil {
			t.Fatal("owned no-replace rename failed", renameErr, syncErr, closeErr)
		}
		archive.ExpectedInfo, _ = os.Lstat(archived)
		archive.ExpectedSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("old\n")))
		switch fault {
		case "wrong-inode":
			archive.ExpectedInfo = parentInfo
		case "digest":
			archive.ExpectedSHA256 = strings.Repeat("0", 64)
		case "overage":
			budget.MaxFiles = 2
		case "parent":
			if err := os.Rename(root, root+"-held"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(root, 0700); err != nil {
				t.Fatal(err)
			}
		}
		err = accountProbeArtifacts(&budget, probeArtifactRotate, []ProbeArtifactClaim{source, archive})
		if fault == "parent" {
			_ = os.Remove(root)
			if restoreErr := os.Rename(root+"-held", root); restoreErr != nil {
				t.Fatal(restoreErr)
			}
		}
		if fault != "" {
			if err == nil || !reflect.DeepEqual(pins, budget.NativeFiles) || !reflect.DeepEqual(claims, budget.claims) || !reflect.DeepEqual(active, budget.active) || budget.held[live] != 12 || budget.observed[live].info == nil {
				t.Fatal("failed rotation changed old authority or exposure", fault, err)
			}
			continue
		}
		if err != nil || budget.NativeFiles[live] != nil || budget.observed[live].info != nil || budget.held[live] != 0 || budget.held[archived] != 12 || budget.claims[archive.ID].MaxFinalBytes != 4 || budget.active[archive.ID] || !budget.active[source.ID] {
			t.Fatal("rotation did not preserve immutable size/hash and separate high-water", err)
		}
		if err := os.WriteFile(live, []byte("next\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := accountProbeArtifacts(&budget, probeArtifactReserve, nil); err != nil || budget.NativeFiles[live] == nil || os.SameFile(source.ExpectedInfo, budget.NativeFiles[live]) {
			t.Fatal("next native log birth was not independently pinned", err)
		}
		if err := os.WriteFile(archived, []byte("changed\n"), 0600); err != nil {
			t.Fatal(err)
		}
		// The change is refused (queued for the run's failure), not this unrelated call.
		if err := accountProbeArtifacts(&budget, probeArtifactReserve, nil); err != nil || len(budget.pendingRefusals) != 1 || budget.pendingRefusals[0].Path != archived || budget.pendingRefusals[0].Rule != "changed-immutable" {
			t.Fatal("archived epoch log remained mutable", err, budget.pendingRefusals)
		}
	}
	for _, fault := range []string{"overlap", "append-shrink", "commit-no-proof", "commit-hash", "commit-inode", "release-present", "release-absent", "ordinary-files", "ordinary-bytes", "finalizer-files", "finalizer-bytes", "finalizer-reserved", "native-growth", "native-overflow", "native-settings", "symlink", "hardlink", "snapshot-release", "snapshot-commit", "snapshot-extra", "snapshot-baseline", "snapshot-unremoved", "finalizer-after-overage", "finalizer-after-files", "native-socket", "foreign-socket", "retire-no-proof", "retire-wrong-inode", "retire-replaced", "retire-overage", "retire-overage-ordinary", "retire-before-launch", "directory-bound", "large-maxfiles", "settings-open-identity", "settings-rename", "settings-temp", "settings-key", "settings-missing", "settings-extra", "settings-alias", "settings-parent", "settings-symlink", "settings-hardlink", "settings-size", "settings-rollback", "settings-temp-cap", "settings-pad-retire", "settings-prelaunch-temp", "settings-temp-dir", "settings-ack-rename", "settings-ack-key", "settings-ack-mode", "vulkan-growth", "vulkan-replace", "vulkan-directory", "vulkan-socket", "vulkan-sibling", "vulkan-parent", "playtime-replace", "playtime-directory", "playtime-socket", "playtime-sibling", "playtime-parent", "playtime-oversize", "playtime-symlink", "playtime-hardlink"} {
		root := t.TempDir()
		if err := os.Chmod(root, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, "artifact")
		if err := os.WriteFile(path, []byte("base"), 0600); err != nil {
			t.Fatal(err)
		}
		rootInfo, err := os.Lstat(root)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		budget := ProbeArtifactBudget{MaxFiles: 4, MaxBytes: 100, FinalizerFiles: 1, FinalizerBytes: 20, Roots: map[string]os.FileInfo{root: rootInfo}, NativeFiles: map[string]os.FileInfo{}, SnapshotRoots: map[string]os.FileInfo{}}
		claim := ProbeArtifactClaim{ID: "writer", Path: path, MaxFinalBytes: 50}
		other := ProbeArtifactClaim{ID: "other", Path: filepath.Join(root, "other"), MaxFinalBytes: 30}
		if strings.HasPrefix(fault, "settings-") {
			budget.MaxFiles, budget.MaxBytes, budget.FinalizerFiles, budget.FinalizerBytes = 32, 8<<20, 2, 1<<20
			parent := filepath.Join(root, "inis")
			if err := os.Mkdir(parent, 0700); err != nil {
				t.Fatal(err)
			}
			config := filepath.Join(parent, "PCSX2.ini")
			initial := []byte("[UI]\nSettingsVersion=1\n[Hotkeys]\nResetVM=\n[EmuCore]\nPINESlot=28094\n[Folders]\nMemoryCards=memcards\n")
			if err := writeProbeArtifact(&budget, probeArtifactNormal, config, bytes.NewReader(initial), int64(len(initial)), fmt.Sprintf("%x", sha256.Sum256(initial)), 0600); err != nil {
				t.Fatal(fault, err)
			}
			values, _, _, err := parseProbeSettings(initial, "private-x11", true)
			if err != nil {
				t.Fatal(err)
			}
			policy := &ProbeNativeSettings{Prepared: budget.claims["artifact:"+config], Parent: budget.Roots[parent], Values: values, Backend: "private-x11"}
			budget.NativeSettings = policy
			if _, err := validateProbeNativeSettings(policy, policy.Prepared.ExpectedInfo); err != nil {
				t.Fatal("initial settings handoff", err)
			}
			if fault == "settings-open-identity" {
				if err := os.Rename(config, config+"-old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(config, initial, 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := validateProbeNativeSettings(policy, policy.Prepared.ExpectedInfo); err == nil || !strings.Contains(err.Error(), "inventory and opened file identities differ") {
					t.Fatal("settings identity diagnostic", err)
				}
				continue
			}
			reservation := policy.Prepared
			reservation.MaxFinalBytes = 1 << 20
			if fault == "settings-prelaunch-temp" {
				if err := os.WriteFile(config+".ABC123", nil, 0600); err != nil {
					t.Fatal(err)
				}
				if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{reservation}); err == nil || policy.Armed || budget.active[reservation.ID] {
					t.Fatal("preexisting temporary gained writer authority", err)
				}
				continue
			}
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{reservation}); err != nil {
				t.Fatal("settings overlap reservation", err)
			}
			policy.Armed = true
			before := budget.observed[config].info
			normalized := "[UI]\r\nSettingsVersion = 1\r\nMainWindowGeometry = AQ==\r\n[UI]\r\nMainWindowState = Ag==\r\n[Hotkeys]\r\nResetVM = \r\n[EmuCore]\r\nPINESlot = 28094\r\n[Folders]\r\nMemoryCards = memcards\r\n[GameListTableView]\r\nHeaderState = Aw==\r\n"
			switch fault {
			case "settings-key":
				normalized = strings.Replace(normalized, "PINESlot = 28094", "PINESlot = 28011", 1)
			case "settings-missing":
				normalized = strings.Replace(normalized, "ResetVM = \r\n", "", 1)
			case "settings-extra":
				normalized += "[Other]\nForeign=true\n"
			case "settings-alias":
				normalized = strings.Replace(normalized, "PINESlot =", "pineslot =", 1)
			case "settings-size":
				normalized += strings.Repeat(" ", 1<<20)
			}
			temporary := config + ".ABC123"
			if fault == "settings-temp-dir" {
				if err := os.Mkdir(temporary, 0700); err != nil {
					t.Fatal(err)
				}
				if err := accountProbeArtifacts(&budget, probeArtifactReserve, nil); err == nil || !os.SameFile(before, budget.observed[config].info) {
					t.Fatal("staging directory bypassed regular-file slot", err)
				}
				continue
			}
			if err := os.WriteFile(temporary, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if fault == "settings-temp" || fault == "settings-temp-cap" {
				if err := accountProbeArtifacts(&budget, probeArtifactReserve, nil); err != nil {
					t.Fatal("empty live temporary", err)
				}
				if err := os.WriteFile(temporary, []byte("partial save"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := accountProbeArtifacts(&budget, probeArtifactReserve, nil); err != nil || budget.held[temporary] != uint64(len("partial save")) {
					t.Fatal("growing temporary slot", err)
				}
				if fault == "settings-temp-cap" {
					budget.MaxFiles = uint64(len(budget.held)) + budget.FinalizerFiles
					if err := os.Remove(temporary); err != nil {
						t.Fatal(err)
					}
					if err := accountProbeArtifacts(&budget, probeArtifactReserve, nil); err == nil || budget.held[temporary] != uint64(len("partial save")) || !budget.ordinaryExceeded {
						t.Fatal("disappeared temporary lost exposure or future slot", err)
					}
					continue
				}
			}
			if err := os.WriteFile(temporary, []byte(normalized), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(temporary, config); err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "settings-parent":
				if err := os.Rename(parent, parent+"-old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(parent, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(config, []byte(normalized), 0600); err != nil {
					t.Fatal(err)
				}
			case "settings-symlink", "settings-hardlink":
				if err := os.Rename(config, config+"-foreign"); err != nil {
					t.Fatal(err)
				}
				if fault == "settings-symlink" {
					err = os.Symlink(config+"-foreign", config)
				} else {
					err = os.Link(config+"-foreign", config)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if fault == "settings-key" {
				if err := os.WriteFile(config+".DEF456", []byte("retained"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			claimsBefore, activeBefore, nativeBefore := maps.Clone(budget.claims), maps.Clone(budget.active), maps.Clone(budget.NativeFiles)
			var ackReplacement os.FileInfo
			if strings.HasPrefix(fault, "settings-ack-") {
				probeArtifactFinalSettingsAckHook = func() {
					replacement := normalized
					mode := os.FileMode(0600)
					if fault == "settings-ack-key" {
						replacement = strings.Replace(replacement, "PINESlot = 28094", "PINESlot = 28011", 1)
					} else if fault == "settings-ack-mode" {
						mode = 0644
					}
					fresh := config + ".FINAL1"
					if err := os.WriteFile(fresh, []byte(replacement), mode); err != nil {
						t.Fatal(err)
					}
					if err := os.Chmod(fresh, mode); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(fresh, config); err != nil {
						t.Fatal(err)
					}
					ackReplacement, err = os.Lstat(config)
					if err != nil {
						t.Fatal(err)
					}
					probeArtifactFinalSettingsAckHook = nil
				}
			}
			requested := []ProbeArtifactClaim(nil)
			if fault == "settings-rollback" {
				requested = []ProbeArtifactClaim{{ID: "", Path: config}}
			}
			err = accountProbeArtifacts(&budget, probeArtifactReserve, requested)
			refused := fault != "settings-rename" && fault != "settings-temp" && fault != "settings-pad-retire" && fault != "settings-ack-rename"
			if (err != nil) != refused {
				t.Fatal(fault, "settings replacement admission", err)
			}
			if refused {
				if fault == "settings-size" && budget.held[config] != uint64(len(normalized)) {
					t.Fatal("oversized replacement lost measured high-water exposure")
				}
				if fault == "settings-key" && budget.held[config+".DEF456"] != uint64(len("retained")) {
					t.Fatal("semantic refusal erased measured staging exposure")
				}
				if !os.SameFile(before, budget.observed[config].info) || !reflect.DeepEqual(claimsBefore, budget.claims) || !reflect.DeepEqual(activeBefore, budget.active) || !reflect.DeepEqual(nativeBefore, budget.NativeFiles) {
					t.Fatal(fault, "refusal published replacement authority")
				}
				continue
			}
			if os.SameFile(before, budget.observed[config].info) || !os.SameFile(policy.Prepared.ExpectedInfo, before) || policy.Prepared.ExpectedSHA256 != fmt.Sprintf("%x", sha256.Sum256(initial)) || budget.claims[reservation.ID].MaxFinalBytes != 1<<20 {
				t.Fatal("normalized replacement lost original proof or destination capacity")
			}
			if fault == "settings-ack-rename" && !os.SameFile(ackReplacement, budget.observed[config].info) {
				t.Fatal("final acknowledged replacement identity was not published")
			}
			if fault == "settings-temp" && budget.held[temporary] != uint64(len("partial save")) {
				t.Fatal("renamed temporary exposure was silently retired")
			}
			if fault == "settings-pad-retire" {
				pad := filepath.Join(root, "pad.sock")
				padClaim := ProbeArtifactClaim{ID: "native:" + pad, Path: pad, Class: probeArtifactNative}
				budget.NativeFiles[pad] = nil
				if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{padClaim}); err != nil {
					t.Fatal(err)
				}
				listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: pad, Net: "unix"})
				if err != nil {
					t.Fatal(err)
				}
				listener.SetUnlinkOnClose(false)
				if err := accountProbeArtifacts(&budget, probeArtifactReserve, nil); err != nil {
					listener.Close()
					t.Fatal(err)
				}
				padClaim.ExpectedInfo = budget.NativeFiles[pad]
				if err := listener.Close(); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(pad); err != nil {
					t.Fatal(err)
				}
				directory, err := os.Open(root)
				if err != nil {
					t.Fatal(err)
				}
				err = directory.Sync()
				err = errors.Join(err, directory.Close())
				if err != nil {
					t.Fatal(err)
				}
				budget.finalizing = true
				if err := accountProbeArtifacts(&budget, probeArtifactRelease, []ProbeArtifactClaim{padClaim}); err != nil {
					t.Fatal("config normalization blocked exact pad retirement", err)
				}
			}
			continue
		}
		group, variant, _ := strings.Cut(fault, "-")
		if group == "vulkan" || group == "playtime" {
			if !slices.Equal(probeVulkanCacheFiles[:], []string{"vulkan_shaders.bin", "vulkan_shaders.idx", "vulkan_pipelines.bin"}) {
				t.Fatal("source Vulkan cache names differ")
			}
			budget.MaxFiles, budget.MaxBytes, budget.FinalizerFiles, budget.FinalizerBytes = 16, 128<<20, 2, 1<<20
			names, dirName, reserve := probeVulkanCacheFiles[:], "cache", uint64(16<<20)
			if group == "playtime" {
				names, dirName, reserve = []string{"playtime.dat"}, "inis", 75
			}
			directory := filepath.Join(root, dirName)
			if err := os.Mkdir(directory, 0700); err != nil {
				t.Fatal(err)
			}
			parent, err := os.Lstat(directory)
			if err != nil {
				t.Fatal(err)
			}
			budget.Roots[directory] = parent
			for _, name := range names {
				path := filepath.Join(directory, name)
				budget.NativeFiles[path] = nil
				if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{{ID: "native:" + path, Path: path, Class: probeArtifactNative, MaxFinalBytes: reserve}}); err != nil {
					t.Fatal(err)
				}
			}
			target := filepath.Join(directory, names[0])
			if variant == "directory" || variant == "socket" || variant == "symlink" || variant == "hardlink" {
				var listener *net.UnixListener
				switch variant {
				case "directory":
					err = os.Mkdir(target, 0700)
				case "symlink":
					err = os.Symlink(path, target)
				case "hardlink":
					err = os.Link(path, target)
				case "socket":
					listener, err = net.ListenUnix("unix", &net.UnixAddr{Name: target, Net: "unix"})
				}
				if err != nil {
					t.Fatal(err)
				}
				accountErr := accountProbeArtifacts(&budget, probeArtifactReserve, nil)
				if listener != nil {
					if err := listener.Close(); err != nil {
						t.Fatal(err)
					}
				}
				if accountErr == nil || budget.NativeFiles[target] != nil {
					t.Fatal("nonregular native file was admitted", fault, accountErr)
				}
				continue
			}
			for _, name := range names {
				seed := "seed"
				if group == "playtime" {
					seed = fmt.Sprintf("%-32s %-20d %-20d\n", "SLPM-65750", 37, 1)
				}
				if err := os.WriteFile(filepath.Join(directory, name), []byte(seed), 0644); err != nil {
					t.Fatal(err)
				}
			}
			sibling := filepath.Join(directory, "unrelated.bin")
			if err := os.WriteFile(sibling, []byte("immutable"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, nil); err != nil {
				t.Fatal("native file births", err)
			}
			pins := maps.Clone(budget.NativeFiles)
			for _, name := range names {
				flags, data := os.O_WRONLY|os.O_APPEND, "append"
				if group == "playtime" {
					flags, data = os.O_WRONLY, fmt.Sprintf("%-32s %-20d %-20d\n", "SLPM-65750", 74, 2)
				} else if name == "vulkan_pipelines.bin" {
					flags, data = os.O_WRONLY|os.O_TRUNC, "p"
				}
				file, err := os.OpenFile(filepath.Join(directory, name), flags, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, writeErr := file.WriteString(data)
				if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
					t.Fatal(err)
				}
			}
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, nil); err != nil {
				t.Fatal("in-place native file writes", err)
			}
			for _, name := range names {
				path := filepath.Join(directory, name)
				want := uint64(len("seedappend"))
				if group == "playtime" {
					want = 75
				} else if name == "vulkan_pipelines.bin" {
					want = uint64(len("seed"))
				}
				if !os.SameFile(pins[path], budget.NativeFiles[path]) || budget.held[path] != want {
					t.Fatal("native mutation lost inode/high-water", name)
				}
			}
			switch variant {
			case "oversize":
				err = os.Truncate(target, 76)
			case "replace":
				if err := os.Rename(target, target+".old"); err != nil {
					t.Fatal(err)
				}
				err = os.WriteFile(target, []byte("foreign"), 0644)
			case "sibling":
				err = os.WriteFile(sibling, []byte("changed"), 0644)
			case "parent":
				if err := os.Rename(directory, directory+"-old"); err != nil {
					t.Fatal(err)
				}
				err = os.Mkdir(directory, 0700)
			}
			if err != nil {
				t.Fatal(err)
			}
			if variant != "growth" {
				held := maps.Clone(budget.held)
				// A changed native file fails the call; a changed sibling is refused
				// for the run (queued) and then charged at its new size.
				err := accountProbeArtifacts(&budget, probeArtifactReserve, nil)
				if variant == "sibling" {
					if err != nil || len(budget.pendingRefusals) != 1 || budget.pendingRefusals[0].Path != sibling || !reflect.DeepEqual(pins, budget.NativeFiles) {
						t.Fatal("changed sibling was not refused", fault, err, budget.pendingRefusals)
					}
					continue
				}
				if err == nil || !reflect.DeepEqual(pins, budget.NativeFiles) || !reflect.DeepEqual(held, budget.held) {
					t.Fatal("foreign native file mutation changed authority/exposure", fault, err)
				}
				if variant == "replace" {
					actual, err := os.ReadFile(target)
					if err != nil || string(actual) != "foreign" {
						t.Fatal("foreign native file replacement changed", err)
					}
				}
				continue
			}
			// Fall through to the existing exact socket retirement/finalizer fixture.
		}
		if fault == "directory-bound" {
			for index := 0; index < 4; index++ {
				if err := os.Mkdir(filepath.Join(root, strconv.Itoa(index)), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{claim}); err == nil || len(budget.claims) != 0 {
				t.Fatalf("empty directory inventory escaped proof limit: %v", err)
			}
			continue
		}
		if fault == "large-maxfiles" {
			budget.MaxFiles = ^uint64(0)
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{claim}); err != nil {
				t.Fatalf("large configured limit overflowed bounded inventory: %v", err)
			}
			continue
		}
		if fault == "native-socket" || fault == "foreign-socket" || strings.HasPrefix(fault, "retire-") || fault == "vulkan-growth" {
			claim.Path, claim.Class, claim.MaxFinalBytes = filepath.Join(root, "pad.sock"), probeArtifactNative, 0
			claim.ID = "native:" + claim.Path
			if fault != "foreign-socket" {
				budget.NativeFiles[claim.Path] = nil
				if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{claim}); err != nil {
					t.Fatal(err)
				}
			}
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: claim.Path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			err = accountProbeArtifacts(&budget, probeArtifactReserve, nil)
			if fault == "foreign-socket" {
				closeErr := listener.Close()
				// Refused for the run (queued), not for this unrelated call.
				if err != nil || closeErr != nil || len(budget.pendingRefusals) != 1 || budget.pendingRefusals[0].Path != claim.Path {
					t.Fatalf("unregistered socket admitted: %v %v %+v", err, closeErr, budget.pendingRefusals)
				}
				continue
			}
			if err != nil || budget.NativeFiles[claim.Path] == nil || budget.held[claim.Path] != 0 {
				listener.Close()
				t.Fatalf("exact owned socket was not counted/pinned: %v", err)
			}
			claim.ExpectedInfo, err = os.Lstat(claim.Path)
			if err != nil {
				listener.Close()
				t.Fatal(err)
			}
			claim.ExpectedSHA256 = fmt.Sprintf("%x", sha256.Sum256(nil))
			if err := accountProbeArtifacts(&budget, probeArtifactCommit, []ProbeArtifactClaim{claim}); err == nil || !budget.active[claim.ID] {
				listener.Close()
				t.Fatal("socket commit was read or acknowledged")
			}
			if strings.HasPrefix(fault, "retire-overage") {
				budget.NativeFiles[path] = info
				if err := os.WriteFile(path, bytes.Repeat([]byte("x"), 101), 0600); err != nil {
					t.Fatal(err)
				}
				if err := accountProbeArtifacts(&budget, probeArtifactReserve, nil); err == nil || !budget.ordinaryExceeded {
					t.Fatal("unrelated ordinary overage was not recorded", err)
				}
				budget.finalizing = fault == "retire-overage"
			}
			if err := listener.Close(); err != nil {
				t.Fatal(err)
			}
			if fault == "retire-no-proof" {
				claim.ExpectedInfo = nil
			}
			if fault == "retire-wrong-inode" {
				claim.ExpectedInfo = info
			}
			if fault == "retire-replaced" {
				if err := os.WriteFile(claim.Path, []byte("foreign"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			pins, claimsBefore, heldBefore, observedBefore, activeBefore := maps.Clone(budget.NativeFiles), maps.Clone(budget.claims), maps.Clone(budget.held), maps.Clone(budget.observed), maps.Clone(budget.active)
			if fault == "retire-before-launch" {
				state := ProbeLifecycleProcesses{Budget: &budget, ArtifactClass: probeArtifactFinalizer}
				_, err = terminateProbeProcesses(&state, ProbeMemoryRuntime{Root: root}, "", time.Millisecond, &claim)
				if claim.ExpectedInfo != nil || state.CleanupAttempts != 0 {
					t.Fatal("pre-launch socket disposal did not consume its proof without process work", err)
				}
			} else {
				err = accountProbeArtifacts(&budget, probeArtifactRelease, []ProbeArtifactClaim{claim})
			}
			refused := fault == "retire-no-proof" || fault == "retire-wrong-inode" || fault == "retire-replaced" || fault == "retire-overage-ordinary"
			if refused {
				if err == nil || !reflect.DeepEqual(pins, budget.NativeFiles) || !reflect.DeepEqual(claimsBefore, budget.claims) || !reflect.DeepEqual(heldBefore, budget.held) || !reflect.DeepEqual(observedBefore, budget.observed) || !reflect.DeepEqual(activeBefore, budget.active) {
					t.Fatal("unproved socket retirement changed authority/exposure", fault, err)
				}
				if fault == "retire-replaced" {
					data, readErr := os.ReadFile(claim.Path)
					if readErr != nil || string(data) != "foreign" {
						t.Fatal("replacement socket artifact was altered", readErr)
					}
				}
				continue
			}
			if err != nil || budget.NativeFiles[claim.Path] != nil || budget.active[claim.ID] {
				t.Fatalf("owned socket absence was not released: %v", err)
			}
			if fault == "retire-overage" {
				if !budget.ordinaryExceeded || budget.held[path] != heldBefore[path] || budget.NativeFiles[path] == nil {
					t.Fatal("retirement forgot unrelated ordinary overage/exposure")
				}
				if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{other}); err == nil {
					t.Fatal("retirement resumed ordinary work after overage")
				}
			}
			finalPath := filepath.Join(root, "final.json")
			if err := writeProbeArtifact(&budget, probeArtifactFinalizer, finalPath, strings.NewReader("{}"), 2, fmt.Sprintf("%x", sha256.Sum256([]byte("{}"))), 0600); err != nil {
				t.Fatal("known socket retirement blocked finalizer", err)
			}
			continue
		}
		if fault == "finalizer-after-overage" || fault == "finalizer-after-files" {
			budget.NativeFiles[path] = info
			claim.Class = probeArtifactNative
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{claim}); err != nil {
				t.Fatal(err)
			}
			if fault == "finalizer-after-overage" {
				if err := os.WriteFile(path, bytes.Repeat([]byte("n"), 81), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				for index := 0; index < 3; index++ {
					if err := os.WriteFile(filepath.Join(root, strconv.Itoa(index)), []byte("n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, nil); err == nil || !budget.ordinaryExceeded {
				t.Fatal("ordinary overage was not retained/refused")
			}
			other.Class, other.MaxFinalBytes = probeArtifactFinalizer, 20
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{other}); err != nil || !budget.ordinaryExceeded {
				t.Fatalf("ordinary overage consumed reserved finalizer capacity: %v", err)
			}
			data := []byte("terminal")
			if err := os.WriteFile(other.Path, data, 0600); err != nil {
				t.Fatal(err)
			}
			other.ExpectedInfo, err = os.Lstat(other.Path)
			if err != nil {
				t.Fatal(err)
			}
			other.ExpectedSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
			if err := accountProbeArtifacts(&budget, probeArtifactCommit, []ProbeArtifactClaim{other}); err != nil || !budget.ordinaryExceeded || budget.claims[other.ID].MaxFinalBytes != 8 {
				t.Fatalf("finalizer durability acknowledgement blocked by ordinary overage: %v", err)
			}
			other.ID, other.Path = "excess-finalizer", filepath.Join(root, "excess")
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{other}); err == nil {
				t.Fatal("finalizer file exhaustion was ignored during overage")
			}
			other.Class = probeArtifactNormal
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{other}); err == nil || !budget.ordinaryExceeded {
				t.Fatal("finalization released ordinary overage to normal work")
			}
			continue
		}
		if strings.HasPrefix(fault, "snapshot-") {
			snaps := filepath.Join(root, "snaps")
			if err := os.Mkdir(snaps, 0700); err != nil {
				t.Fatal(err)
			}
			old := filepath.Join(snaps, "old.png")
			if err := os.WriteFile(old, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			snapshotInfo, err := os.Lstat(snaps)
			if err != nil {
				t.Fatal(err)
			}
			budget.SnapshotRoots[snaps] = snapshotInfo
			budget.Roots[snaps] = snapshotInfo // Nested root must not duplicate inventory.
			claim.Path, claim.Class, claim.MaxFinalBytes = snaps, probeArtifactNative, 10
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{claim}); err != nil {
				t.Fatal(fault, err)
			}
			fresh := filepath.Join(snaps, "native.png")
			if err := os.WriteFile(fresh, []byte("new"), 0600); err != nil {
				t.Fatal(err)
			}
			if fault == "snapshot-extra" {
				if err := os.WriteFile(filepath.Join(snaps, "foreign.png"), []byte("x"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "snapshot-baseline" {
				if err := os.WriteFile(old, []byte("changed"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err = accountProbeArtifacts(&budget, probeArtifactReserve, nil)
			if fault == "snapshot-extra" || fault == "snapshot-baseline" {
				if err == nil || budget.claims[claim.ID].MaxFinalBytes != 10 {
					t.Fatalf("%s lost conservative reservation: %v", fault, err)
				}
				continue
			}
			if err != nil {
				t.Fatal(fault, err)
			}
			if fault == "snapshot-commit" {
				claim.Path = fresh
				claim.ExpectedInfo, err = os.Lstat(fresh)
				if err != nil {
					t.Fatal(err)
				}
				claim.ExpectedSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("new")))
				if err := accountProbeArtifacts(&budget, probeArtifactCommit, []ProbeArtifactClaim{claim}); err != nil || budget.claims[claim.ID].Path != fresh || budget.claims[claim.ID].MaxFinalBytes != 3 || len(budget.snapshotBaseline) != 0 {
					t.Fatalf("snapshot commit did not bind writer identity: %v", err)
				}
			} else {
				if fault != "snapshot-unremoved" {
					if err := os.Remove(fresh); err != nil {
						t.Fatal(err)
					}
				}
				claim.ExpectedInfo = snapshotInfo
				err = accountProbeArtifacts(&budget, probeArtifactRelease, []ProbeArtifactClaim{claim})
				if (err != nil) != (fault == "snapshot-unremoved") || err == nil && (len(budget.claims) != 0 || len(budget.held) != 2) {
					t.Fatalf("%s release ignored baseline/new-file proof: %v %+v", fault, err, budget.held)
				}
				if fault == "snapshot-unremoved" && (!budget.active[claim.ID] || budget.claims[claim.ID].MaxFinalBytes != 10 || budget.snapshotBirth[claim.ID] != fresh || budget.held[fresh] != 3) {
					t.Fatal("unremoved late snapshot lost its original conservative reservation", budget.claims, budget.held)
				}
			}
			continue
		}
		switch fault {
		case "ordinary-files":
			budget.MaxFiles = 2
			claim = other
		case "ordinary-bytes":
			claim = other
			claim.MaxFinalBytes = 77
		case "finalizer-files":
			claim = other
			claim.Class, claim.MaxFinalBytes = probeArtifactFinalizer, 10
		case "finalizer-bytes":
			claim = other
			claim.Class, claim.MaxFinalBytes = probeArtifactFinalizer, 21
		case "native-growth", "native-overflow":
			claim.Class = probeArtifactNative
			budget.NativeFiles[path] = info
		case "native-settings":
			claim.Class = probeArtifactNative
		case "symlink":
			if err := os.Symlink(path, filepath.Join(root, "alias")); err != nil {
				t.Fatal(err)
			}
		case "hardlink":
			if err := os.Link(path, filepath.Join(root, "alias")); err != nil {
				t.Fatal(err)
			}
		}
		err = accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{claim})
		if fault == "symlink" {
			// A link elsewhere is refused for the run, not for this unrelated reserve.
			if err != nil || len(budget.pendingRefusals) != 1 || budget.pendingRefusals[0].Path != filepath.Join(root, "alias") || budget.pendingRefusals[0].Rule != "not-regular" {
				t.Fatalf("symlink was not refused: %v %+v", err, budget.pendingRefusals)
			}
			continue
		}
		if slices.Contains([]string{"ordinary-files", "ordinary-bytes", "finalizer-bytes", "native-settings", "hardlink"}, fault) {
			if err == nil || len(budget.claims) != 0 {
				t.Fatalf("%s unsafe reservation admitted: %v", fault, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(fault, err)
		}
		switch fault {
		case "overlap":
			claim.MaxFinalBytes = 25
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{claim}); err != nil || budget.claims[claim.ID].MaxFinalBytes != 50 {
				t.Fatalf("same-ID reserve shrank outstanding exposure: %v", err)
			}
			claim.ID = "second-writer"
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{claim, other}); err != nil {
				t.Fatalf("same-path claims double-counted observed bytes: %v", err)
			}
		case "append-shrink", "commit-no-proof", "commit-hash", "commit-inode":
			if fault == "commit-inode" {
				if err := os.Rename(path, filepath.Join(root, "original")); err != nil {
					t.Fatal(err)
				}
			}
			data := []byte("appended")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			claim.ExpectedInfo, err = os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			claim.ExpectedSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
			if fault == "commit-no-proof" {
				claim.ExpectedInfo = nil
			}
			if fault == "commit-hash" {
				claim.ExpectedSHA256 = strings.Repeat("0", 64)
			}
			err = accountProbeArtifacts(&budget, probeArtifactCommit, []ProbeArtifactClaim{claim})
			if fault == "append-shrink" {
				other.MaxFinalBytes = 72
				if err != nil || accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{other}) != nil || budget.claims[claim.ID].MaxFinalBytes != 8 {
					t.Fatalf("append commit did not shrink after writer proof: %v", err)
				}
			} else if err == nil || budget.claims[claim.ID].MaxFinalBytes != 50 {
				t.Fatalf("%s released unproved reservation: %v", fault, err)
			}
		case "release-present", "release-absent":
			if fault == "release-absent" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			err = accountProbeArtifacts(&budget, probeArtifactRelease, []ProbeArtifactClaim{claim})
			if (err != nil) != (fault == "release-present") || err == nil && (len(budget.claims) != 0 || len(budget.held) != 0) {
				t.Fatalf("%s ignored absence proof: %v", fault, err)
			}
		case "finalizer-files":
			claim.ID, claim.Path = "second-finalizer", filepath.Join(root, "second")
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{claim}); err == nil || len(budget.claims) != 1 {
				t.Fatalf("finalizer file pool exceeded: %v", err)
			}
		case "finalizer-reserved":
			other.MaxFinalBytes = 20
			other.Class = probeArtifactFinalizer
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{other}); err != nil {
				t.Fatal(err)
			}
			if err := accountProbeArtifacts(&budget, probeArtifactRelease, []ProbeArtifactClaim{other}); err != nil {
				t.Fatal(err)
			}
			other.ID, other.Path, other.Class, other.MaxFinalBytes = "jpeg", filepath.Join(root, "image.jpg"), probeArtifactNormal, 31
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{other}); err == nil {
				t.Fatal("ordinary image spent reserved finalizer bytes")
			}
		case "native-growth", "native-overflow":
			size := 60
			if fault == "native-overflow" {
				size = 81
			}
			if err := os.WriteFile(path, bytes.Repeat([]byte("n"), size), 0600); err != nil {
				t.Fatal(err)
			}
			err = accountProbeArtifacts(&budget, probeArtifactReserve, nil)
			if (err != nil) != (fault == "native-overflow") || budget.held[path] != uint64(size) || budget.claims[claim.ID].MaxFinalBytes != 50 {
				t.Fatalf("%s growth not retained separately: %v %+v", fault, err, budget.held)
			}
			if fault == "native-growth" {
				other.MaxFinalBytes = 21
				if err := accountProbeArtifacts(&budget, probeArtifactReserve, []ProbeArtifactClaim{other}); err == nil {
					t.Fatal("native observed growth hidden by smaller reservation")
				}
			}
		}
	}
	for _, fault := range []string{"valid", "budget-valid", "tagged", "caller-tags", "prefix", "mode", "hardlink", "identity", "ordinal", "capacity", "preexisting"} {
		root := t.TempDir()
		path := filepath.Join(root, "events.jsonl")
		journal := ProbeEventJournal{Events: []probeJournalEntry{}}
		t.Cleanup(journal.log.close)
		// A tagged journal splices its segment and the criteria for the event
		// kind before the closing brace; "sample" is unmapped, so it carries
		// the segment kind's criteria alone.
		stamped := func(event json.RawMessage) []byte { return append(bytes.Clone(event), '\n') }
		if fault == "tagged" || fault == "caller-tags" {
			segment := ProbeSegmentTag{ID: "L-06s", Kind: "smoke", Platform: "linux"}
			if err := (&ProbeEventJournal{}).stamp(ProbeSegmentTag{ID: "L-06s", Kind: "lifecycle-z", Platform: "linux"}); err == nil {
				t.Fatal("journal stamped with a kind missing from the criteria map")
			}
			if err := journal.stamp(segment); err != nil || journal.stamp(segment) == nil {
				t.Fatalf("journal stamp is not set exactly once: %v", err)
			}
			stamped = func(event json.RawMessage) []byte {
				return slices.Concat(event[:len(event)-1], []byte(`,"segment":{"id":"L-06s","kind":"smoke","platform":"linux"},"criteria":["probe_orchestration_evidence.06"]}`), []byte{'\n'})
			}
		}
		if fault == "budget-valid" {
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			pin, err := os.Lstat(root)
			if err != nil {
				t.Fatal(err)
			}
			journal.Budget = &ProbeArtifactBudget{MaxFiles: 8, MaxBytes: 8 << 20, Roots: map[string]os.FileInfo{root: pin}}
		}
		first := json.RawMessage(`{"event":"sample","event_id":1}`)
		if fault == "preexisting" {
			if err := os.WriteFile(path, []byte("foreign\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := publishProbeEvent(root, &journal, first); err == nil || journal.log.size != 0 || journal.log.state.info != nil || len(journal.Events) != 0 {
				t.Fatalf("preexisting journal was acknowledged: %+v %v", journal, err)
			}
			continue
		}
		published, err := publishProbeEvent(root, &journal, first)
		if err != nil || published.Offset != 0 || !bytes.Equal(published.Data, stamped(first)) || len(journal.Events) != 1 || journal.log.state.info == nil {
			t.Fatalf("initial journal acknowledgement: %+v %v", published, err)
		}
		before, beforeErr := os.ReadFile(path)
		beforeInfo := journal.log.state.info
		if beforeErr != nil {
			t.Fatal(beforeErr)
		}
		second := json.RawMessage(`{"event":"sample","event_id":2}`)
		switch fault {
		case "prefix":
			err = os.WriteFile(path, []byte("foreign\n"), 0600)
		case "mode":
			err = os.Chmod(path, 0400)
		case "hardlink":
			err = os.Link(path, filepath.Join(root, "second-link"))
		case "identity":
			err = os.Rename(path, filepath.Join(root, "original"))
			if err == nil {
				err = os.WriteFile(path, before, 0600)
			}
		case "tagged":
			second = json.RawMessage(`{"event":"go-watch-progress","event_id":2}`)
		case "caller-tags":
			second = json.RawMessage(`{"event":"go-watch-progress","event_id":2,"criteria":[]}`)
		case "ordinal":
			second = json.RawMessage(`{"event":"sample","event_id":4}`)
		case "capacity":
			second = json.RawMessage(`{"event_id":2,"padding":"` + strings.Repeat("x", 4<<20) + `"}`)
		}
		if err != nil {
			t.Fatal(err)
		}
		diskBefore, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		published, err = publishProbeEvent(root, &journal, second)
		if fault == "valid" || fault == "budget-valid" || fault == "tagged" {
			expected := append(bytes.Clone(before), stamped(second)...)
			disk, _ := os.ReadFile(path)
			if err != nil || published.Offset != int64(len(before)) || !bytes.Equal(disk, expected) || len(journal.Events) != 2 || !os.SameFile(beforeInfo, journal.log.state.info) {
				t.Fatalf("append journal acknowledgement: %+v %v", published, err)
			}
		} else {
			diskAfter, readErr := os.ReadFile(path)
			if err == nil || readErr != nil || journal.log.size != int64(len(before)) || !bytes.Equal(diskBefore, diskAfter) || len(journal.Events) != 1 || !os.SameFile(beforeInfo, journal.log.state.info) {
				t.Fatalf("journal %s advanced without acknowledgement: %v %v", fault, err, readErr)
			}
		}
	}
	for _, width := range []int{0, 64*48*3 - 1, 64*48*3 + 1} {
		if _, _, err := compareProbeFrames(make([]byte, width), make([]byte, 64*48*3)); err == nil {
			t.Fatalf("frame pair accepted current length%d", width)
		}
		if _, _, err := compareProbeFrames(make([]byte, 64*48*3), make([]byte, width)); err == nil {
			t.Fatalf("frame pair accepted previous length%d", width)
		}
	}
	for _, value := range []byte{0, 255} {
		sum, mean, err := compareProbeFrames(bytes.Repeat([]byte{value}, 64*48*3), make([]byte, 64*48*3))
		if err != nil || sum != uint64(value)*9216 || mean != float64(value) {
			t.Fatalf("frame pair literal extremes: %d %v %v", sum, mean, err)
		}
	}
	data, err := os.ReadFile("testdata/probe-records.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Bundle   json.RawMessage
		Expected map[string]any
		Cases    []struct {
			Name          string
			RemoveRoles   []string          `json:"remove_roles"`
			DuplicateRole string            `json:"duplicate_role"`
			DuplicateKey  bool              `json:"duplicate_key"`
			CopyRoles     map[string]string `json:"copy_roles"`
			Changes       []struct {
				Role   string
				File   string
				Path   []string
				Value  any
				Delete bool
			}
			Expected            map[string]any
			OmitExpected        []string `json:"omit_expected"`
			Error               string
			CurrentWindowsError string `json:"current_windows_error"`
		}
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, test := range fixture.Cases {
		var document map[string]any
		if err := json.Unmarshal(fixture.Bundle, &document); err != nil {
			t.Fatal(test.Name, err)
		}
		records := []any{}
		for _, value := range document["records"].([]any) {
			record := value.(map[string]any)
			if !slices.Contains(test.RemoveRoles, record["role"].(string)) {
				records = append(records, value)
			}
		}
		document["records"] = records
		for destination, source := range test.CopyRoles {
			var copied any
			for _, value := range records {
				if record := value.(map[string]any); record["role"] == source {
					encoded, _ := json.Marshal(record["data"])
					if err := json.Unmarshal(encoded, &copied); err != nil {
						t.Fatal(test.Name, err)
					}
				}
			}
			for _, value := range records {
				if record := value.(map[string]any); record["role"] == destination {
					record["data"] = copied
				}
			}
		}
		for _, change := range test.Changes {
			target := document
			if change.Role != "" || change.File != "" {
				collection, role := records, change.Role
				if change.File != "" {
					collection, role = document["files"].([]any), change.File
				}
				for _, value := range collection {
					record := value.(map[string]any)
					if record["role"] == role {
						target = record
						if change.Role != "" {
							target = record["data"].(map[string]any)
						}
					}
				}
			}
			for _, key := range change.Path[:len(change.Path)-1] {
				target = target[key].(map[string]any)
			}
			key := change.Path[len(change.Path)-1]
			if change.Delete {
				delete(target, key)
			} else {
				target[key] = change.Value
			}
		}
		if test.DuplicateRole != "" {
			for _, value := range records {
				if value.(map[string]any)["role"] == test.DuplicateRole {
					document["records"] = append(records, value)
					break
				}
			}
		}
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(test.Name, err)
		}
		if test.DuplicateKey {
			raw = bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
		}
		before := bytes.Clone(raw)
		report, err := admitProbeRecords(raw, probeRecordsSaved)
		if filepath.IsAbs("/probe-project") {
			current, currentErr := admitProbeRecords(raw, probeRecordsCurrent)
			if fmt.Sprint(currentErr) != fmt.Sprint(err) || !reflect.DeepEqual(current, report) {
				t.Fatal(test.Name, "legacy runtime and saved admission differ", currentErr, err)
			}
		}
		if test.CurrentWindowsError != "" && !filepath.IsAbs("/probe-project") {
			_, err := admitProbeRecords(raw, probeRecordsCurrent)
			if err == nil || err.Error() != test.CurrentWindowsError {
				t.Fatalf("%s: Windows current admission: got %v, want %q", test.Name, err, test.CurrentWindowsError)
			}
		}
		if !bytes.Equal(raw, before) {
			t.Fatal(test.Name, "admission changed input")
		}
		if test.Error != "" {
			if err == nil || err.Error() != test.Error {
				t.Fatalf("%s: got %v, want %q", test.Name, err, test.Error)
			}
			continue
		}
		if err != nil {
			t.Fatal(test.Name, err)
		}
		expected := maps.Clone(fixture.Expected)
		for key, value := range test.Expected {
			expected[key] = value
		}
		for _, key := range test.OmitExpected {
			delete(expected, key)
		}
		expected["bundle_sha256"] = fmt.Sprintf("%x", sha256.Sum256(raw))
		order, pins := []any{}, map[string]any{}
		for _, value := range document["records"].([]any) {
			record := value.(map[string]any)
			role := record["role"].(string)
			encoded, _ := json.Marshal(record["data"])
			order = append(order, role)
			pins[role] = fmt.Sprintf("%x", sha256.Sum256(encoded))
		}
		expected["record_order"], expected["record_sha256"] = order, pins
		encoded, err := json.Marshal(report)
		if err != nil {
			t.Fatal(test.Name, err)
		}
		var actual map[string]any
		if err := json.Unmarshal(encoded, &actual); err != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatalf("%s: full report mismatch: %s, expected %v (%v)", test.Name, encoded, expected, err)
		}
		// None of the bundle's claimed runtime paths exist; only the bundle is read.
		bundlePath := t.TempDir() + "/records.json"
		if err := os.WriteFile(bundlePath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		var cli bytes.Buffer
		if err := run([]string{"--probe-records", bundlePath}, &cli); err != nil || strings.TrimSpace(cli.String()) != string(encoded) {
			t.Fatalf("%s: CLI differs: %v %s", test.Name, err, cli.String())
		}
	}
	// Full reports were frozen from source contracts before the report was run.
	evidenceData, err := os.ReadFile("testdata/probe-evidence.json")
	if err != nil {
		t.Fatal(err)
	}
	var evidenceFixture struct {
		Bundle   json.RawMessage
		Expected map[string]any
		Cases    []struct {
			Name    string
			Changes []struct {
				Path   []string
				Value  any
				Delete bool
			}
			Expected map[string]any
			Error    string
		}
	}
	if err := json.Unmarshal(evidenceData, &evidenceFixture); err != nil {
		t.Fatal(err)
	}
	for _, test := range evidenceFixture.Cases {
		var document map[string]any
		if err := json.Unmarshal(evidenceFixture.Bundle, &document); err != nil {
			t.Fatal(err)
		}
		for _, change := range test.Changes {
			var target any = document
			for _, key := range change.Path[:len(change.Path)-1] {
				switch container := target.(type) {
				case map[string]any:
					target = container[key]
				case []any:
					index, err := strconv.Atoi(key)
					if err != nil {
						t.Fatal(err)
					}
					target = container[index]
				default:
					t.Fatal(test.Name, "invalid fixture path")
				}
			}
			key := change.Path[len(change.Path)-1]
			switch container := target.(type) {
			case map[string]any:
				if change.Delete {
					delete(container, key)
				} else {
					container[key] = change.Value
				}
			case []any:
				index, err := strconv.Atoi(key)
				if err != nil || change.Delete {
					t.Fatal(test.Name, "invalid fixture array change")
				}
				container[index] = change.Value
			default:
				t.Fatal(test.Name, "invalid fixture target")
			}
		}
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		before := bytes.Clone(raw)
		report, err := reportProbeEvidence(raw)
		if !bytes.Equal(raw, before) {
			t.Fatal(test.Name, "evidence report changed source")
		}
		if test.Error != "" {
			if err == nil || err.Error() != test.Error {
				t.Fatalf("%s: got %v, want %q", test.Name, err, test.Error)
			}
			continue
		}
		if err != nil {
			t.Fatal(test.Name, err)
		}
		expected := maps.Clone(evidenceFixture.Expected)
		for key, value := range test.Expected {
			expected[key] = value
		}
		expected["bundle_sha256"] = fmt.Sprintf("%x", sha256.Sum256(raw))
		expected["events"] = document["events"]
		encoded, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		var actual map[string]any
		if err := json.Unmarshal(encoded, &actual); err != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatalf("%s: full evidence report mismatch: %s; expected %v (%v)", test.Name, encoded, expected, err)
		}
		again, err := reportProbeEvidence(raw)
		if err != nil || !reflect.DeepEqual(report, again) {
			t.Fatal(test.Name, "nondeterministic report", err)
		}
		bundlePath := t.TempDir() + "/evidence.json"
		if err := os.WriteFile(bundlePath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		var cli bytes.Buffer
		if err := run([]string{"--probe-evidence", bundlePath}, &cli); err != nil || strings.TrimSpace(cli.String()) != string(encoded) {
			t.Fatalf("%s: evidence CLI differs: %v %s", test.Name, err, cli.String())
		}
	}
	// Literal packet/decoder goldens precede acquisition. UseNumber preserves u64.
	memoryData, err := os.ReadFile("testdata/probe-memory.json")
	if err != nil {
		t.Fatal(err)
	}
	var memoryFixture struct {
		Bundle    json.RawMessage
		Expected  json.RawMessage
		ExitCases []struct {
			Name, State, Fault string
			Error, Done        bool
		} `json:"exit_cases"`
		Cases []struct {
			Name    string
			Changes []struct {
				Path  []string
				Value any
			}
			Expected map[string]json.RawMessage
			Error    string
		}
		NativePackets struct {
			Label        string
			Observations []ProbeMemoryObservation
			Cuts         []struct{ Name, Error string }
		} `json:"native_packets"`
	}
	memoryDecoder := json.NewDecoder(bytes.NewReader(memoryData))
	memoryDecoder.UseNumber()
	if err := memoryDecoder.Decode(&memoryFixture); err != nil {
		t.Fatal(err)
	}
	for _, test := range memoryFixture.Cases {
		var document map[string]any
		decoder := json.NewDecoder(bytes.NewReader(memoryFixture.Bundle))
		decoder.UseNumber()
		if err := decoder.Decode(&document); err != nil {
			t.Fatal(err)
		}
		for _, change := range test.Changes {
			var target any = document
			for _, key := range change.Path[:len(change.Path)-1] {
				switch object := target.(type) {
				case map[string]any:
					target = object[key]
				case []any:
					index, _ := strconv.Atoi(key)
					target = object[index]
				default:
					t.Fatal(test.Name, "invalid memory fixture path")
				}
			}
			key := change.Path[len(change.Path)-1]
			switch object := target.(type) {
			case map[string]any:
				object[key] = change.Value
			case []any:
				index, _ := strconv.Atoi(key)
				object[index] = change.Value
			default:
				t.Fatal(test.Name, "invalid memory fixture target")
			}
		}
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		before := bytes.Clone(raw)
		report, err := readProbeMemory(raw, nil)
		if !bytes.Equal(raw, before) {
			t.Fatal(test.Name, "memory reader changed source")
		}
		if test.Error != "" {
			if err == nil || err.Error() != test.Error {
				t.Fatalf("%s: got %v, want %s", test.Name, err, test.Error)
			}
			continue
		}
		if err != nil {
			t.Fatal(test.Name, err)
		}
		var expected map[string]any
		decoder = json.NewDecoder(bytes.NewReader(memoryFixture.Expected))
		decoder.UseNumber()
		if err := decoder.Decode(&expected); err != nil {
			t.Fatal(err)
		}
		for key, value := range test.Expected {
			var decoded any
			decoder = json.NewDecoder(bytes.NewReader(value))
			decoder.UseNumber()
			if err := decoder.Decode(&decoded); err != nil {
				t.Fatal(err)
			}
			expected[key] = decoded
		}
		expected["bundle_sha256"] = fmt.Sprintf("%x", sha256.Sum256(raw))
		admissionBytes, err := json.Marshal(document["admission"])
		if err != nil {
			t.Fatal(err)
		}
		expected["session_evidence_sha256"] = fmt.Sprintf("%x", sha256.Sum256(admissionBytes))
		encoded, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		var actual map[string]any
		decoder = json.NewDecoder(bytes.NewReader(encoded))
		decoder.UseNumber()
		if err := decoder.Decode(&actual); err != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatalf("%s: full memory report differs: %s; expected %v (%v)", test.Name, encoded, expected, err)
		}
		path := t.TempDir() + "/memory.json"
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		var cli bytes.Buffer
		if err := run([]string{"--probe-memory", path}, &cli); err != nil || strings.TrimSpace(cli.String()) != string(encoded) {
			t.Fatal(test.Name, "memory CLI differs", err)
		}
	}
	// Native .04 packets (probe-memory-native04.txt; no .03 credit) through
	// the cut loop the diagnostic-03 judge runs: replayed whole they give
	// their recorded values, and each packet cut at every boundary, the
	// others whole, is refused with the fixture's literal text and no report.
	// They are read under the bundle's saved admission, one scalar each.
	native := memoryFixture.NativePackets
	if len(native.Observations) != 4 || len(native.Cuts) != len(probeReplayCuts) {
		t.Fatal("native packet fixture or cut table size differs", len(native.Observations), len(native.Cuts))
	}
	var nativeBase ProbeMemoryBundle
	if err := json.Unmarshal(memoryFixture.Bundle, &nativeBase); err != nil {
		t.Fatal(err)
	}
	nativeBase.WordGuards, nativeBase.DiagnosticVersion, nativeBase.Decoders = nil, "", nil
	for _, observation := range native.Observations {
		nativeBase.Decoders = append(nativeBase.Decoders, ProbeMemoryDecoder{ID: observation.ID, Kind: "scalar", Requests: []string{observation.ID}})
	}
	whole, err := replayProbeMemoryObservations(nativeBase, native.Observations)
	if err != nil || !reflect.DeepEqual(whole.Observations, native.Observations) {
		t.Fatal(native.Label, "whole replay differs", err, whole.Observations)
	}
	for index, observation := range native.Observations {
		reply, _ := hex.DecodeString(observation.ReplyHex)
		for cutIndex, cut := range probeReplayCuts {
			if cut.Name != native.Cuts[cutIndex].Name || cut.Refusal != native.Cuts[cutIndex].Error {
				t.Fatalf("%s: cut %d is %q %q, the fixture names %+v", native.Label, cutIndex, cut.Name, cut.Refusal, native.Cuts[cutIndex])
			}
			observations := slices.Clone(native.Observations)
			observations[index].ReplyHex = hex.EncodeToString(cut.Cut(reply))
			partial, err := replayProbeMemoryObservations(nativeBase, observations)
			if err == nil || err.Error() != native.Cuts[cutIndex].Error || !reflect.DeepEqual(partial, ProbeMemoryReport{}) {
				t.Fatalf("%s: %s cut %s gave %v %+v", native.Label, observation.ID, cut.Name, err, partial)
			}
		}
	}
	if len(memoryFixture.ExitCases) != 19 {
		t.Fatal("literal process-exit cases")
	}
	for _, row := range memoryFixture.ExitCases {
		root := t.TempDir()
		processRoot := filepath.Join(root, "proc", "421")
		if row.Fault != "missing-proc-root" {
			if err := os.Mkdir(filepath.Join(root, "proc"), 0700); err != nil {
				t.Fatal(err)
			}
		}
		if row.Fault != "missing-process" && row.Fault != "missing-proc-root" {
			if err := os.MkdirAll(processRoot, 0700); err != nil {
				t.Fatal(err)
			}
			stat := fmt.Sprintf("421 (probe peer) %s %s123 0\n", row.State, strings.Repeat("0 ", 18))
			switch row.Fault {
			case "malformed":
				stat = "421 (probe peer) Z broken\n"
			case "wrong-pid":
				stat = strings.Replace(stat, "421 (", "422 (", 1)
			}
			for name, data := range map[string]string{"stat": stat, "cmdline": "fixture-program\x00", "exe": "fixture-build"} {
				if name == "stat" && (row.Fault == "missing-stat" || row.Fault == "nil-expected-missing" || row.Fault == "missing-stat-symlink-exe") || name == "cmdline" && row.Fault == "missing-cmdline" || name == "exe" && row.Fault == "missing-exe" {
					continue
				}
				if name == "cmdline" && row.Fault == "changed-cmdline" || name == "exe" && row.Fault == "changed-exe" {
					data = "changed"
				}
				if name == "exe" && row.Fault == "missing-stat-symlink-exe" {
					if err := os.Symlink("stat", filepath.Join(processRoot, name)); err != nil {
						t.Fatal(err)
					}
					continue
				}
				if err := os.WriteFile(filepath.Join(processRoot, name), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if row.Fault == "permission-stat" {
				if os.Geteuid() == 0 {
					t.Log("root bypasses fixture file permissions")
					continue
				}
				if err := os.Chmod(filepath.Join(processRoot, "stat"), 0000); err != nil {
					t.Fatal(err)
				}
			}
		}
		expected := &ProbeProcessRecord{PID: 421, Starttime: 123, Cmdline: []string{"fixture-program"}}
		switch row.Fault {
		case "nil-expected", "nil-expected-missing":
			expected = nil
		case "invalid-pid":
			expected.PID = 422
		case "invalid-start":
			expected.Starttime = 0
		case "reused":
			expected.Starttime++
		}
		_, err := observeProbeProcess(ProbeMemoryRuntime{Provenance: "synthetic_peer", Root: root}, 421, expected, fmt.Sprintf("%x", sha256.Sum256([]byte("fixture-build"))))
		if (err != nil) != row.Error || errors.Is(err, os.ErrProcessDone) != row.Done {
			t.Fatalf("%s process-exit classification: %v", row.Name, err)
		}
	}
	identityRoot := t.TempDir()
	identityProcessRoot := filepath.Join(identityRoot, "proc", "421")
	if err := os.MkdirAll(identityProcessRoot, 0700); err != nil {
		t.Fatal(err)
	}
	identityStat := fmt.Sprintf("421 (probe peer) S %s123 0\n", strings.Repeat("0 ", 18))
	for name, data := range map[string]string{"stat": identityStat, "cmdline": "fixture-program\x00", "exe": "fixture-build"} {
		if err := os.WriteFile(filepath.Join(identityProcessRoot, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	identityRuntime := ProbeMemoryRuntime{Provenance: "synthetic_peer", Root: identityRoot}
	identityBuild := fmt.Sprintf("%x", sha256.Sum256([]byte("fixture-build")))
	pinned, err := observeProbeProcess(identityRuntime, 421, nil, identityBuild)
	if err != nil || pinned.ExecutableSHA256 != identityBuild || pinned.ExecutableDevice == 0 || pinned.ExecutableInode == 0 || pinned.ExecutableSize == 0 || pinned.ExecutableMtimeNS == 0 || pinned.ExecutableCtimeNS == 0 {
		t.Fatal("initial process observation did not create a complete executable pin", err)
	}
	if _, err := observeProbeProcess(identityRuntime, 421, &pinned, identityBuild); err != nil {
		t.Fatal("complete executable pin was not accepted", err)
	}
	if _, err := observeProbeProcess(identityRuntime, 421, &pinned, strings.Repeat("0", 64)); err == nil {
		t.Fatal("complete executable pin accepted the wrong build")
	}
	replacement := filepath.Join(identityProcessRoot, "replacement")
	if err := os.WriteFile(replacement, []byte("fixture-build"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, filepath.Join(identityProcessRoot, "exe")); err != nil {
		t.Fatal(err)
	}
	if _, err := observeProbeProcess(identityRuntime, 421, &pinned, identityBuild); err == nil {
		t.Fatal("replaced executable retained process authority")
	}
	// Flatpak contracts are literal offline facts, never permission to enumerate host processes.
	flatpakData, err := os.ReadFile("testdata/probe-flatpak.json")
	if err != nil {
		t.Fatal(err)
	}
	var flatpakFixture struct {
		Profile    ProbeLifecycleProfile
		LaunchArgs []string `json:"launch_args"`
		NativeArgs []string `json:"native_args"`
		PlanCases  []struct {
			Name, Fault string
			Error       bool
		} `json:"plan_cases"`
		AdmissionCases []struct {
			Name, Fault string
			Error       bool
		} `json:"admission_cases"`
		StartupCases []struct {
			Name, Log       string
			Complete, Error bool
		} `json:"startup_cases"`
		SelectorCases []struct {
			Name, Fault          string
			Matched, Unqualified int
			Error                bool
		} `json:"selector_cases"`
	}
	if err := json.Unmarshal(flatpakData, &flatpakFixture); err != nil {
		t.Fatal(err)
	}
	// Golden bytes: the Windows launch and identity blocks are omitted for
	// Linux, so a Linux profile keeps its facts hash and a Linux process
	// record keeps its JSON. A Windows creation FILETIME (above 2^53) keeps
	// every digit through JSON.
	if got := probeLifecycleFactsSHA(flatpakFixture.Profile); got != "e45958f348c4de15dee2c969d67b8fa4f6ed80242306aaa1d34cf28a717f0ce2" {
		t.Fatalf("Linux profile facts hash changed: %s", got)
	}
	linuxRecord, _ := json.Marshal(ProbeProcessRecord{PID: 421, Starttime: 9000, State: "S", Cmdline: []string{"pcsx2"}})
	if string(linuxRecord) != `{"pid":421,"starttime":9000,"state":"S","cmdline":["pcsx2"]}` {
		t.Fatalf("Linux process record bytes changed: %s", linuxRecord)
	}
	windowsRecord := ProbeProcessRecord{PID: 7, Starttime: 134090000000000123, Windows: &ProbeWindowsProcess{CreationFILETIME: 134090000000000123, Assurance: "handle"}}
	var decodedRecord ProbeProcessRecord
	if raw, err := json.Marshal(windowsRecord); err != nil || json.Unmarshal(raw, &decodedRecord) != nil || decodedRecord.Starttime != windowsRecord.Starttime || decodedRecord.Windows == nil || *decodedRecord.Windows != *windowsRecord.Windows {
		t.Fatalf("Windows process identity does not round-trip: %+v", decodedRecord)
	}
	for _, row := range flatpakFixture.PlanCases {
		profileBytes, _ := json.Marshal(flatpakFixture.Profile)
		var profile ProbeLifecycleProfile
		if err := json.Unmarshal(profileBytes, &profile); err != nil {
			t.Fatal(err)
		}
		switch row.Fault {
		case "slot-custom":
			profile.Flatpak.PINESlot = 28012
		case "slot-default":
			profile.Flatpak.PINESlot = 28011
		case "slot-negative":
			profile.Flatpak.PINESlot = -1
		case "slot-large":
			profile.Flatpak.PINESlot = 65536
		case "argv0":
			profile.Flatpak.RuntimeArgv0 = ""
		case "project":
			profile.Flatpak.ProjectRoot = "/elsewhere"
		case "iso":
			input := profile.Inputs["iso"]
			input.Path = "/fixture/source/fixture.iso"
			profile.Inputs["iso"] = input
		case "grant":
			profile.Flatpak.LauncherArgs = []string{"--filesystem=/"}
		case "runtime-prefix":
			profile.ProgramArgs = []string{"-datapath=/foreign"}
		case "launcher-hash":
			profile.Flatpak.Launcher.SHA256 = ""
		case "windows-and-flatpak":
			profile.Windows = &ProbeWindowsLaunch{WindowClass: "Qt6110QWindowIcon"}
		}
		before, _ := json.Marshal(profile)
		launchProgram, args, nativeArgs, err := planProbeLaunch(profile)
		after, _ := json.Marshal(profile)
		if (err != nil) != row.Error || !bytes.Equal(before, after) {
			t.Fatalf("%s launch plan/mutation: %v", row.Name, err)
		}
		if !row.Error && (launchProgram != profile.Flatpak.Launcher || !slices.Equal(args, flatpakFixture.LaunchArgs) || !slices.Equal(nativeArgs, flatpakFixture.NativeArgs)) {
			t.Fatalf("%s literal launch/native argv differs", row.Name)
		}
	}
	// The windows block runs the program directly; its main-window class must
	// be a Qt window class. The plan is lexical, so a copied-back Windows root
	// is judged on Linux too; only the launch itself needs Windows.
	windowsProfile := flatpakFixture.Profile
	windowsProfile.Flatpak, windowsProfile.Windows = nil, &ProbeWindowsLaunch{WindowClass: "Qt6110QWindowIcon"}
	if launchProgram, args, _, err := planProbeLaunch(windowsProfile); err != nil || (launchProgram != windowsProfile.Program || args[len(args)-1] != windowsProfile.Inputs["iso"].Path) {
		t.Fatal("windows launch plan", err)
	}
	// Tagged windows, a Windows root gets the Windows argv on any host.
	tagged := windowsProfile
	tagged.Root, tagged.Segment, tagged.Inputs = `C:\campaign\run`, &ProbeSegmentTag{ID: "W-0", Kind: "diagnostic-03", Platform: "windows"}, maps.Clone(windowsProfile.Inputs)
	tagged.Inputs["iso"] = RegistryInput{Path: `C:\campaign\game.iso`, Size: 1, SHA256: strings.Repeat("1", 64)}
	if _, args, _, err := planProbeLaunch(tagged); err != nil || !slices.Equal(args, append(slices.Clone(tagged.ProgramArgs), "-datapath", `C:\campaign\run\profile`, "-logfile", `C:\campaign\run\profile\emulog.txt`, "-batch", `C:\campaign\game.iso`)) {
		t.Fatal("windows-tagged launch plan", args, err)
	}
	// The launch names the private profile and its log itself, so a Windows
	// prefix that names either is refused.
	for _, argument := range []string{"-logfile=C:\\elsewhere.txt", "--datapath", "-LogFile"} {
		prefixed := tagged
		prefixed.ProgramArgs = append(slices.Clone(tagged.ProgramArgs), argument)
		if _, _, _, err := planProbeLaunch(prefixed); err == nil || err.Error() != "launch prefix overrides canonical grants or runtime identity" {
			t.Fatal("windows launch plan accepted the prefix", argument, err)
		}
	}
	windowsProfile.Windows = &ProbeWindowsLaunch{WindowClass: "Notepad"}
	if _, _, _, err := planProbeLaunch(windowsProfile); err == nil {
		t.Fatal("windows launch plan accepted a non-Qt main-window class")
	}
	// The ViGEm pad needs the Windows block and its pinned client DLL.
	client := &RegistryInput{Path: "/fixture/ViGEmClient.dll", Size: 4096, SHA256: strings.Repeat("c", 64)}
	for _, row := range []struct {
		name    string
		launch  *ProbeWindowsLaunch
		accepts bool
	}{
		{"no windows block", nil, false},
		{"no client pin", &ProbeWindowsLaunch{WindowClass: "Qt6110QWindowIcon"}, false},
		{"relative client", &ProbeWindowsLaunch{WindowClass: "Qt6110QWindowIcon", ViGEmClient: &RegistryInput{Path: "ViGEmClient.dll", Size: 4096, SHA256: client.SHA256}}, false},
		{"pinned client", &ProbeWindowsLaunch{WindowClass: "Qt6110QWindowIcon", ViGEmClient: client}, true},
	} {
		windowsProfile.PadBackend, windowsProfile.Windows = probeViGEmBackend, row.launch
		if _, _, _, err := planProbeLaunch(windowsProfile); (err == nil) != row.accepts {
			t.Fatal("vigem-x360 launch plan", row.name, err)
		}
	}
	privateBytes, _ := json.Marshal(flatpakFixture.Profile)
	var privateProfile ProbeLifecycleProfile
	_ = json.Unmarshal(privateBytes, &privateProfile)
	privateProfile.PadBackend, privateProfile.Flatpak.PINESlot = "private-x11", 28012
	privateProfile.PrivateX11 = &ProbeX11Spec{Display: ":89", Authority: RegistryInput{Path: "/fixture/private.auth", Size: 58, SHA256: strings.Repeat("a", 64)}, ServerProgram: RegistryInput{Path: "/fixture/Xephyr", Size: 128, SHA256: strings.Repeat("b", 64)}, Server: ProbeProcessRecord{PID: 399, Starttime: 77, State: "S", Cmdline: []string{"/fixture/Xephyr", ":89", "-screen", "1024x768", "-auth", "/fixture/private.auth", "-nolisten", "tcp", "-no-host-grab", "-noreset"}}}
	for _, fault := range []string{"", "warm", "cold", "pause", "unpause", "load-saved", "select-saved-file", "restore-saved", "saved-no-resume", "saved-no-scenario", "saved-no-seed", "unused-warm-load", "unused-cold-load", "unused-restore", "recover", "resume", "resume-no-seed", "resume-not-first", "recover-no-budget", "default-slot", "display", "server", "reset", "credential", "wrong-backend", "unsupported-operation"} {
		encoded, _ := json.Marshal(privateProfile)
		var profile ProbeLifecycleProfile
		_ = json.Unmarshal(encoded, &profile)
		switch fault {
		case "warm", "cold", "pause", "unpause":
			profile.Requests = []ProbeLifecycleRequest{{Operation: "initial"}, {Operation: fault}, {Operation: "stop"}}
		case "load-saved", "select-saved-file", "restore-saved", "saved-no-resume", "saved-no-scenario", "saved-no-seed":
			_ = json.Unmarshal([]byte(`{"root":"/fixture/prior"}`), &profile.Resume)
			seed := uint64(23)
			profile.Seed = &seed
			profile.Scenario = &ProbeScenarioSpec{ID: "first-save-nondefault"}
			operation := fault
			if strings.HasPrefix(fault, "saved-no-") {
				operation = "load-saved"
			}
			profile.Requests = []ProbeLifecycleRequest{{Operation: "resume"}, {Operation: operation}, {Operation: "stop"}}
			switch fault {
			case "saved-no-resume":
				profile.Resume = nil
			case "saved-no-scenario":
				profile.Scenario = nil
			case "saved-no-seed":
				profile.Seed = nil
			}
		case "unused-warm-load", "unused-cold-load", "unused-restore":
			profile.Scenario = &ProbeScenarioSpec{ID: "first-save-nondefault"}
			profile.Requests = []ProbeLifecycleRequest{{Operation: "initial"}, {Operation: strings.TrimPrefix(fault, "unused-")}, {Operation: "stop"}}
		case "recover", "recover-no-budget":
			profile.Requests = []ProbeLifecycleRequest{{Operation: "initial"}, {Operation: "observe-frame"}, {Operation: "stop"}, {Operation: "recover"}, {Operation: "stop"}}
			if fault == "recover" {
				profile.Policy = &ProbeLifecyclePolicy{MaxRecoveries: 1}
			}
		case "resume", "resume-no-seed", "resume-not-first":
			_ = json.Unmarshal([]byte(`{"root":"/fixture/prior"}`), &profile.Resume)
			seed := uint64(23)
			profile.Seed = &seed
			profile.Requests = []ProbeLifecycleRequest{{Operation: "resume"}, {Operation: "stop"}}
			if fault == "resume-no-seed" {
				profile.Seed = nil
			} else if fault == "resume-not-first" {
				profile.Requests[0].Operation = "initial"
			}
		case "default-slot":
			profile.Flatpak.PINESlot = 28011
		case "display":
			profile.PrivateX11.Display = ":0"
		case "server":
			profile.PrivateX11.Server.Starttime = 0
		case "reset":
			profile.PrivateX11.Server.Cmdline = profile.PrivateX11.Server.Cmdline[:9]
		case "credential":
			profile.PrivateX11.Authority.SHA256 = ""
		case "wrong-backend":
			profile.PadBackend = "uinput"
		case "unsupported-operation":
			profile.Requests[0].Operation = "load"
		}
		before, _ := json.Marshal(profile)
		_, argv, native, err := planProbeLaunch(profile)
		after, _ := json.Marshal(profile)
		supported := slices.Contains([]string{"", "warm", "cold", "pause", "unpause", "load-saved", "select-saved-file", "restore-saved", "recover", "resume"}, fault)
		if (err == nil) != supported || !bytes.Equal(before, after) {
			t.Fatal("private keyboard plan/refusal/mutation", fault, err)
		}
		if supported && (!slices.Equal(argv, append([]string{"run", "--socket=x11", "--nosocket=wayland", "--env=QT_QPA_PLATFORM=xcb"}, flatpakFixture.LaunchArgs[1:]...)) || !slices.Equal(native, flatpakFixture.NativeArgs)) {
			t.Fatal("private keyboard grant changed native argv or omitted fixed display route")
		}
	}
	var keyboard ProbePadLayout
	_ = json.Unmarshal(probePadLayout, &keyboard)
	bindings := map[string]string{"CROSS": "Keyboard/X", "CIRCLE": "Keyboard/C", "START": "Keyboard/Return", "UP": "Keyboard/Up", "DOWN": "Keyboard/Down", "L3": "Keyboard/F6", "GUIDE": "Keyboard/F8"}
	for name, button := range keyboard.Buttons {
		if button.KeyboardBinding != bindings[name] {
			t.Fatal("private keyboard subset changed", name)
		}
	}
	if fmt.Sprintf("%x", sha256.Sum256(probePadLayout)) != "b083cf1e0e99f3e8e7c7a7c7ddce84c373c04995be64448183fdb924c4afbf5f" {
		t.Fatal("historical seven-key capture source changed")
	}
	// The shared pad grammar: framing, ranges, names, releaseall order and quit
	// after a read error.
	var grammarLayout ProbePadLayout
	if err := json.Unmarshal(probePadLayout, &grammarLayout); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		command, backend, op string
		readErr              error
		valid                bool
	}{
		{"tap cross+l2 0.5", "event-sink", "tap", nil, true},
		{"tap CROSS 0.009", "event-sink", "tap", nil, false},
		{"tap CROSS 1.5", "event-sink", "tap", nil, false},
		{"tap CROSS NaN", "event-sink", "tap", nil, false},
		{"tap NOPE 0.1", "event-sink", "tap", nil, false},
		{"tap CROSS 0.1", "event-sink", "tap", io.ErrUnexpectedEOF, false},
		{"tap GUIDE 0.1 capture-1", "event-sink", "", nil, false},
		{"releaseall", "event-sink", "releaseall", nil, true},
		{"quit", "event-sink", "quit", io.ErrUnexpectedEOF, true},
		{"quit " + strings.Repeat("x", 300), "event-sink", "", nil, false},
	} {
		parsed, valid := parseProbePadCommand([]byte(row.command), row.readErr, grammarLayout, row.backend, map[string]bool{"START": true, "CROSS": true})
		if parsed.op != row.op || valid != row.valid {
			t.Fatalf("%q parsed as %+v valid %t", row.command, parsed, valid)
		}
		if row.op == "releaseall" && !slices.Equal(parsed.names, []string{"CROSS", "START"}) {
			t.Fatal("releaseall names are not every held name in order", parsed.names)
		}
	}
	// Invalid supplements fail in the real service owner before any SDK/client call.
	for _, binding := range []string{"Keyboard/F9", "Keyboard/F8", "Keyboard/Shift & Keyboard/F7"} {
		ready, done := make(chan error, 1), make(chan error, 1)
		serveProbePad(context.Background(), ProbePadSpec{Backend: "private-x11", WarmKeyboardBinding: binding}, ready, done, nil)
		readyErr, doneErr := <-ready, <-done
		if readyErr == nil || doneErr == nil || !strings.Contains(readyErr.Error(), "warm keyboard recipe") {
			t.Fatal("invalid warm recipe reached private setup", binding, readyErr, doneErr)
		}
	}
	// Both the SDK and no-SDK owners refuse before any server/process access.
	{
		padRoot := t.TempDir()
		_ = os.Chmod(padRoot, 0700)
		parent, err := os.Open(padRoot)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		ready, done := make(chan error, 1), make(chan error, 1)
		var published ProbeArtifactClaim
		go serveProbePad(ctx, ProbePadSpec{Root: padRoot, Backend: "event-sink", DeviceParent: parent, Published: &published}, ready, done, nil)
		readyErr := <-ready
		// The service answers framed commands reached through dialProbePad.
		for _, row := range [][2]string{{"tap CROSS 0.01", "ok\n"}, {"tap CROSS+CROSS 0.01", "err invalid owned pad command\n"}, {"releaseall", "ok\n"}} {
			if readyErr != nil {
				break
			}
			connection, err := dialProbePad(padRoot, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
			_, err = io.WriteString(connection, row[0])
			if err == nil {
				err = connection.CloseWrite()
			}
			reply, readErr := io.ReadAll(connection)
			_ = connection.Close()
			if err != nil || readErr != nil || string(reply) != row[1] {
				t.Fatalf("%q replied %q: %v %v", row[0], reply, err, readErr)
			}
		}
		closeErr := parent.Close()
		data, readErr := os.ReadFile(filepath.Join(padRoot, "pad-device.json"))
		info, statErr := os.Lstat(filepath.Join(padRoot, "pad-device.json"))
		cancel()
		doneErr := <-done
		if readyErr != nil || closeErr != nil || readErr != nil || statErr != nil || doneErr != nil || published.ExpectedInfo == nil || !os.SameFile(published.ExpectedInfo, info) || published.MaxFinalBytes != uint64(len(data)) || published.ExpectedSHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
			t.Fatal("unsampled service writer lacks its actual durable artifact", published, readyErr, closeErr, readErr, statErr, doneErr)
		}
		if _, err := parent.Stat(); err == nil {
			t.Fatal("writer parent descriptor was not closed")
		}
	}
	if _, err := emitProbeX11(context.Background(), ProbeX11Spec{}, nil, "", nil, false, nil); err == nil {
		t.Fatal("private X11 accepted an unbounded operation")
	}
	if probeX11Available {
		// Exercise the actual dial boundary without a server, authentication or input.
		root := t.TempDir()
		display := ":diagnostic-" + filepath.Base(root)
		if _, err := os.Lstat(filepath.Join("/tmp/.X11-unix", "X"+display[1:])); !os.IsNotExist(err) {
			t.Fatal("diagnostic display must be absent", err)
		}
		executable, err := os.ReadFile("/proc/self/exe")
		if err != nil {
			t.Fatal(err)
		}
		build := fmt.Sprintf("%x", sha256.Sum256(executable))
		self, err := observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_child"}, os.Getpid(), nil, build)
		if err != nil {
			t.Fatal(err)
		}
		authority := binary.BigEndian.AppendUint16(nil, 65535)
		for _, field := range [][]byte{nil, []byte(display[1:]), []byte("MIT-MAGIC-COOKIE-1"), make([]byte, 16)} {
			authority = binary.BigEndian.AppendUint16(authority, uint16(len(field)))
			authority = append(authority, field...)
		}
		authPath := filepath.Join(root, "authority")
		if err := os.WriteFile(authPath, authority, 0600); err != nil {
			t.Fatal(err)
		}
		spec := ProbeX11Spec{Display: display, Server: self, ServerProgram: RegistryInput{SHA256: build}, Authority: RegistryInput{Path: authPath, Size: int64(len(authority)), SHA256: fmt.Sprintf("%x", sha256.Sum256(authority))}}
		for _, pressed := range []bool{true, false} {
			pins := [2]uint16{6, 7}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_, err := emitProbeX11(ctx, spec, &self, build, []string{"F8"}, pressed, &pins)
			cancel()
			if !errors.Is(err, syscall.ENOENT) || !strings.Contains(err.Error(), fmt.Sprintf("keys=[\"F8\"] pressed=%t", pressed)) || pins != [2]uint16{6, 7} {
				t.Fatal("private input dial lost edge, cause or forwarder identity", pressed, err, pins)
			}
			var remaining, preflight, dial time.Duration
			for _, field := range strings.Fields(err.Error()) {
				name, value, _ := strings.Cut(field, "=")
				switch name {
				case "remaining_at_dial", "preflight_elapsed", "dial_elapsed":
					value = strings.TrimSuffix(value, ":")
					duration, parseErr := time.ParseDuration(value)
					if parseErr != nil {
						t.Fatal("unreadable monotonic dial diagnostic", field, parseErr)
					}
					switch name {
					case "remaining_at_dial":
						remaining = duration
					case "preflight_elapsed":
						preflight = duration
					case "dial_elapsed":
						dial = duration
					}
				}
			}
			if remaining <= 0 || remaining > time.Second || preflight <= 0 || dial <= 0 || remaining+preflight > time.Second {
				t.Fatal("incoherent dial timing", remaining, preflight, dial, err)
			}
		}
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		_, err = emitProbeX11(ctx, spec, &self, build, []string{"F8"}, false, &[2]uint16{6, 7})
		cancel()
		if err == nil || !strings.Contains(err.Error(), "live bounded deadline") || strings.Contains(err.Error(), "remaining_at_dial") {
			t.Fatal("expired entry was confused with a dial failure", err)
		}
	}
	for _, row := range []struct {
		Pins   *[2]uint16
		Target *ProbeProcessRecord
	}{
		{},
		{Target: &ProbeProcessRecord{}},
		{Pins: &[2]uint16{}, Target: &ProbeProcessRecord{}},
		{Pins: &[2]uint16{6, 0}, Target: &ProbeProcessRecord{}},
		{Pins: &[2]uint16{0, 7}, Target: &ProbeProcessRecord{}},
		{Pins: &[2]uint16{6, 6}, Target: &ProbeProcessRecord{}},
		{Pins: &[2]uint16{6, 7}},
		{Pins: &[2]uint16{6, 0}},
	} {
		var before [2]uint16
		if row.Pins != nil {
			before = *row.Pins
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := emitProbeX11(ctx, ProbeX11Spec{}, row.Target, "", nil, false, row.Pins)
		cancel()
		if err == nil || probeX11Available && !strings.Contains(err.Error(), "forwarder pins") || row.Pins != nil && *row.Pins != before {
			t.Fatal("private X11 accepted or mutated incomplete/reused forwarder pins", row, err)
		}
	}
	ready, done := make(chan error, 1), make(chan error, 1)
	serveProbePad(context.Background(), ProbePadSpec{Backend: "private-x11"}, ready, done, nil)
	if <-ready == nil || <-done == nil {
		t.Fatal("private pad accepted absent pinned credentials/native binding")
	}
	// Shared publication/accounting fixtures need no child process or lifecycle run.
	{
		profile := flatpakFixture.Profile
		for _, row := range []struct{ LateFailure, Witness, LinuxJPEG, BadEncoder bool }{{}, {LateFailure: true}, {Witness: true}, {LateFailure: true, Witness: true}, {LinuxJPEG: true}, {BadEncoder: true}} {
			if row.LinuxJPEG && !testLinuxJPEG {
				continue
			}
			lateFailure := row.LateFailure
			candidate := profile
			candidate.Root = t.TempDir()
			if err := os.Chmod(candidate.Root, 0700); err != nil {
				t.Fatal(err)
			}
			policy := ProbeFramePolicy{MaxRunSeconds: 60, MaxRetainedFrames: 4, MaxManagedFiles: 64, MaxManagedBytes: 8 << 20, MaxJournalBytes: 8 << 20}
			policy.RetainFirstRawWitness = row.Witness
			if row.LinuxJPEG || row.BadEncoder {
				codec := probeLinuxJPEG
				if row.BadEncoder {
					codec.LibrarySHA256 = strings.Repeat("0", 64)
				}
				policy.JPEGEncoder = &codec
			}
			if lateFailure {
				policy.MaxJournalBytes = 256
			}
			candidate.Frames = &policy
			rootInfo, err := os.Lstat(candidate.Root)
			if err != nil {
				t.Fatal(err)
			}
			snapshots := filepath.Join(candidate.Root, "snaps")
			if err := os.Mkdir(snapshots, 0700); err != nil {
				t.Fatal(err)
			}
			snapshotInfo, err := os.Lstat(snapshots)
			if err != nil {
				t.Fatal(err)
			}
			budget := ProbeArtifactBudget{MaxFiles: policy.MaxManagedFiles, MaxBytes: policy.MaxManagedBytes, Roots: map[string]os.FileInfo{candidate.Root: rootInfo}, SnapshotRoots: map[string]os.FileInfo{snapshots: snapshotInfo}}
			journal := ProbeEventJournal{Budget: &budget, MaxBytes: policy.MaxJournalBytes}
			csv := []byte("frame,t,mode,story,week\n")
			csvPath := filepath.Join(candidate.Root, "frames.csv")
			if err := os.WriteFile(csvPath, csv, 0600); err != nil {
				t.Fatal(err)
			}
			csvInfo, err := os.Lstat(csvPath)
			if err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			state := ProbeFrameRun{Policy: policy, Budget: &budget, Started: started, Runtime: ProbeCaptureRuntime{Snapshots: snapshots}, CardPath: filepath.Join(candidate.Root, "card.ps2")}
			if err := state.csv.adopt(&budget, nil, csvPath, csv, csvInfo); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(state.csv.close)
			t.Cleanup(journal.log.close)
			parent := json.RawMessage(`{"event":"go-frame-capture","event_id":1,"checkpoint":0,"capture_id":"publisher-fixture","time":"2026-11-16T00:00:00+0000"}`)
			published, err := publishProbeEvent(candidate.Root, &journal, parent)
			if err != nil {
				t.Fatal("publisher source event", err)
			}
			sample := ProbeFrameSample{Normalized: &image.NRGBA{Pix: bytes.Repeat([]byte{3, 0, 0, 255}, 640*480), Stride: 640 * 4, Rect: image.Rect(0, 0, 640, 480)}, Sample: bytes.Repeat([]byte{3, 0, 0}, 64*48), Facts: ProbeFrameComparisonResult{Status: "AVAILABLE"}}
			sample.Facts.ComparisonRGBSHA256 = fmt.Sprintf("%x", sha256.Sum256(sample.Sample))
			receipt := ProbeCaptureReceipt{CaptureID: "publisher-fixture", EventID: 1, Session: candidate.Session, Status: "SAMPLED", LogOffset: published.Offset, LogHex: hex.EncodeToString(published.Data), LogSHA256: fmt.Sprintf("%x", sha256.Sum256(published.Data)), MemoryBefore: &ProbeMemoryReport{Observations: []ProbeMemoryObservation{{ID: "tag0", Value: 0}, {ID: "tag1", Value: 1}, {ID: "tag2", Value: 2}}}}
			if row.Witness {
				var original bytes.Buffer
				if err := png.Encode(&original, sample.Normalized); err != nil {
					t.Fatal(err)
				}
				sample.OriginalPNG = original.Bytes()
				receipt.Provenance, receipt.Representation = "owned_go", "transient-rgb640"
				receipt.ImageSHA256, receipt.ImageBytes = fmt.Sprintf("%x", sha256.Sum256(sample.OriginalPNG)), int64(len(sample.OriginalPNG))
			}
			err = publishProbeFrame(candidate, &journal, &state, sample, receipt, started.Add(time.Second))
			if row.BadEncoder {
				_, statErr := os.Lstat(filepath.Join(candidate.Root, "f0001.jpg"))
				if err == nil || !os.IsNotExist(statErr) || state.Summary.SelectedCommits != 0 || state.Summary.PendingJPEG != "" || state.csv.size != int64(len(csv)) || len(journal.Events) != 1 {
					t.Fatal("bad codec advanced frame publication", err, statErr)
				}
				continue
			}
			witnessBefore := map[string][]byte{}
			for _, name := range []string{"f0001.source.png", "f0001.source.json"} {
				data, readErr := os.ReadFile(filepath.Join(candidate.Root, name))
				if row.Witness {
					if readErr != nil || budget.held[filepath.Join(candidate.Root, name)] != uint64(len(data)) {
						t.Fatal("witness bytes lost conservative accounting", name, readErr)
					}
					witnessBefore[name] = data
				} else if !os.IsNotExist(readErr) {
					t.Fatal("default publisher wrote a raw witness", name, readErr)
				}
			}
			if row.Witness {
				canonical, _ := json.Marshal(receipt)
				if !bytes.Equal(witnessBefore["f0001.source.png"], sample.OriginalPNG) || !bytes.Equal(witnessBefore["f0001.source.json"], canonical) {
					t.Fatal("witness differs from exact original buffer/unchanged SAMPLED receipt")
				}
			}
			if lateFailure {
				if err == nil || !strings.HasPrefix(err.Error(), "frame journal acknowledgment:") || state.Summary.PendingJPEG != "f0001.jpg" || state.Summary.PendingJPEGSHA256 == "" || !state.Summary.PendingCSV || state.Summary.SelectedCommits != 0 || state.Previous != nil || !state.LastSelected.IsZero() || state.Summary.LastJPEG != "" || len(journal.Events) != 1 {
					t.Fatal("late journal refusal lost durable partial facts or advanced selection", state.Summary, err)
				}
				persistedCSV, readErr := os.ReadFile(csvPath)
				jpegBytes, imageErr := os.ReadFile(filepath.Join(candidate.Root, state.Summary.PendingJPEG))
				if readErr != nil || imageErr != nil || int64(len(persistedCSV)) != state.csv.size || len(bytes.Split(bytes.TrimSpace(persistedCSV), []byte{'\n'})) != 2 || fmt.Sprintf("%x", sha256.Sum256(jpegBytes)) != state.Summary.PendingJPEGSHA256 {
					t.Fatal("late refusal lost JPEG/CSV acknowledged bytes", readErr, imageErr)
				}
				if err := publishProbeFrame(candidate, &journal, &state, sample, receipt, started.Add(2*time.Second)); err == nil || !strings.Contains(err.Error(), "no partial transaction") {
					t.Fatal("partial frame transaction was replayable", err)
				}
				continue
			}
			if err != nil || state.Summary.SelectedCommits != 1 || !bytes.Equal(state.Previous, sample.Sample) || state.Summary.PendingJPEG != "" || state.Summary.PendingCSV {
				t.Fatal("publisher acknowledged ordinary baseline", state.Summary, err)
			}
			selectedCSV, selectedAt := state.csv.size, state.LastSelected
			parent = json.RawMessage(`{"event":"save-complete","event_id":3,"checkpoint":1,"capture_id":{"legacy":"ignored"},"time":[0,false]}`)
			published, err = publishProbeEvent(candidate.Root, &journal, parent)
			if err != nil {
				t.Fatal("checkpoint publisher source event", err)
			}
			receipt.Checkpoint, receipt.EventID, receipt.Status = 1, 3, "CAPTURED"
			receipt.LogOffset, receipt.LogHex, receipt.LogSHA256 = published.Offset, hex.EncodeToString(published.Data), fmt.Sprintf("%x", sha256.Sum256(published.Data))
			if err := publishProbeFrame(candidate, &journal, &state, sample, receipt, started.Add(2*time.Second)); err != nil || state.Summary.CheckpointCommits != 1 || state.Summary.SelectedCommits != 1 || !bytes.Equal(state.Previous, sample.Sample) || !state.LastSelected.Equal(selectedAt) || state.csv.size != selectedCSV {
				t.Fatal("identical checkpoint did not bypass filtering without changing ordinary baseline", state.Summary, err)
			}
			if row.LinuxJPEG {
				// Pillow 12.3.0 independently encoded the solid RGB(3,0,0) fixture at both qualities.
				for _, output := range []struct {
					path, sha      string
					event, quality int
				}{
					{"f0001.jpg", "52ac54d754a668172d71ca624c81ab0e56635905ef21e9bcff076958038bf686", 1, 82},
					{"checkpoint-frames/publisher-fixture.jpg", "50c6300cd1ccaa9bb56f6e861d17c91d513b2090d635d8336e68327be652000e", 3, 75},
				} {
					var ack struct {
						Codec   string `json:"codec_qualification"`
						Quality int    `json:"jpeg_quality"`
						SHA     string `json:"jpeg_sha256"`
					}
					jpg, err := os.ReadFile(filepath.Join(candidate.Root, output.path))
					event, eventErr := journal.event(output.event)
					if err != nil || eventErr != nil || json.Unmarshal(event.Data, &ack) != nil || ack.Codec != probeLinuxJPEG.Preset || ack.Quality != output.quality || ack.SHA != output.sha || fmt.Sprintf("%x", sha256.Sum256(jpg)) != output.sha {
						t.Fatal("published JPEG differs from Pillow fixture", output.path, ack, err)
					}
				}
			}
			if row.Witness {
				// The single run-wide selection count survives an epoch change.
				state.Summary.Epoch++
				receipt.Epoch = state.Summary.Epoch
				receipt.Checkpoint, receipt.EventID, receipt.Status = 0, 5, "SAMPLED"
				receipt.CaptureID = "publisher-next-epoch"
				parent = json.RawMessage(`{"event":"go-frame-capture","event_id":5,"checkpoint":0,"capture_id":"publisher-next-epoch","time":"2026-11-16T00:00:00+0000"}`)
				published, err = publishProbeEvent(candidate.Root, &journal, parent)
				if err != nil {
					t.Fatal(err)
				}
				receipt.LogOffset, receipt.LogHex, receipt.LogSHA256 = published.Offset, hex.EncodeToString(published.Data), fmt.Sprintf("%x", sha256.Sum256(published.Data))
				if err := publishProbeFrame(candidate, &journal, &state, sample, receipt, started.Add(3*time.Second)); err != nil || state.Summary.SelectedCommits != 2 {
					t.Fatal("next epoch ordinary publication", err)
				}
				for name, before := range witnessBefore {
					after, err := os.ReadFile(filepath.Join(candidate.Root, name))
					if err != nil || !bytes.Equal(before, after) {
						t.Fatal("later epoch replaced the first run witness", name, err)
					}
				}
			}
		}
	}
	directProfile := flatpakFixture.Profile
	directProfile.Flatpak = nil
	directProfile.ProgramArgs = []string{"-existing-prefix"}
	_, directArgs, directNative, directErr := planProbeLaunch(directProfile)
	if directErr != nil || !slices.Equal(directArgs, []string{"-existing-prefix", "-datapath", "/fixture/generated/session/profile", "-batch", "/fixture/generated/work/fixture.iso"}) || !slices.Equal(directNative, append([]string{directProfile.Program.Path}, directArgs...)) {
		t.Fatal("direct launch order changed", directErr)
	}
	for _, row := range flatpakFixture.StartupCases {
		paths, complete, err := validateProbeStartup([]byte(row.Log), "/fixture/generated/session/profile/PCSX2")
		if (err != nil) != row.Error || complete != row.Complete || paths["Snapshots"] != "/fixture/generated/session/profile/PCSX2/snaps" {
			t.Fatalf("%s startup prefix: complete=%v err=%v", row.Name, complete, err)
		}
	}
	var frameGoAdmission json.RawMessage
	for _, row := range flatpakFixture.AdmissionCases {
		profileBytes, _ := json.Marshal(flatpakFixture.Profile)
		var profile ProbeLifecycleProfile
		if err := json.Unmarshal(profileBytes, &profile); err != nil {
			t.Fatal(err)
		}
		epoch := 0
		owned := ProbeProcessRecord{PID: 421, Starttime: 123, State: "S", Cmdline: slices.Clone(flatpakFixture.NativeArgs), Session: profile.Session, ISO: profile.Inputs["iso"].Path, ISOSHA256: profile.Inputs["iso"].SHA256, Profile: filepath.Join(profile.Root, "profile"), Epoch: &epoch, PINESocket: "/tmp/fixture-runtime/pcsx2.sock", EnvironmentSHA256: strings.Repeat("1", 64)}
		if strings.HasPrefix(row.Fault, "slot-") || row.Fault == "after-custom-socket" {
			profile.Flatpak.PINESlot, owned.PINESlot = 28012, 28012
			owned.PINESocket += ".28012"
		}
		launcher := ProbeProcessRecord{PID: 321, Starttime: 100, State: "S", Cmdline: []string{"bwrap", "--source-wrapper"}}
		startup := RegistryInput{Path: filepath.Join(profile.Root, "startup-epoch-0.json"), Size: 1, SHA256: strings.Repeat("2", 64)}
		step := ProbeLifecycleStep{Request: profile.Requests[0], Status: "COMPLETED", Epoch: 0, Owned: &owned, Launcher: &launcher, Startup: &startup, Effects: []string{"prepare", "pad", "launch", "verify"}}
		facts := profile
		facts.Requests = nil
		factsBytes, _ := json.Marshal(facts)
		step.ProfileSHA256 = fmt.Sprintf("%x", sha256.Sum256(factsBytes))
		switch row.Fault {
		case "slot-record":
			owned.PINESlot = 28013
		case "slot-suffix":
			owned.PINESocket = "/tmp/fixture-runtime/pcsx2.sock"
		case "slot-default":
			profile.Flatpak.PINESlot, owned.PINESlot = 28011, 28011
			owned.PINESocket = "/tmp/fixture-runtime/pcsx2.sock"
			facts = profile
			facts.Requests = nil
			factsBytes, _ = json.Marshal(facts)
			step.ProfileSHA256 = fmt.Sprintf("%x", sha256.Sum256(factsBytes))
		case "native-argv":
			owned.Cmdline = []string{profile.Flatpak.Launcher.Path, "run", probeFlatpakAppID}
		case "launcher":
			step.Launcher = nil
		case "startup":
			step.Startup = nil
		case "startup-epoch":
			startup.Path = filepath.Join(profile.Root, "startup-epoch-1.json")
		case "endpoint":
			owned.PINESocket = ""
		case "environment":
			owned.EnvironmentSHA256 = ""
		case "profile-hash":
			step.ProfileSHA256 = strings.Repeat("0", 64)
		case "native-birth":
			owned.Starttime = 0
		}
		dataRoot := filepath.Join(profile.Root, "profile", "PCSX2")
		view := ProbeProfileRecord{Datapath: owned.Profile, DataRoot: dataRoot, SourceSettings: profile.Inputs["settings"].Path, SourceSettingsSHA256: profile.Inputs["settings"].SHA256, SourceCard: profile.Inputs["card"].Path, SourceCardSHA256: profile.Inputs["card"].SHA256, Card: filepath.Join(dataRoot, "memcards", "probe-slot1.ps2"), CardInitialSHA256: profile.Inputs["card"].SHA256, BIOS: filepath.Join(dataRoot, "bios", filepath.Base(profile.Inputs["bios"].Path))}
		ownedBytes, _ := json.Marshal(owned)
		viewBytes, _ := json.Marshal(view)
		after := owned
		switch row.Fault {
		case "after-slot":
			after.PINESlot = 28012
		case "after-custom-socket":
			after.PINESocket = "/tmp/fixture-runtime/pcsx2.sock.28013"
		case "after-environment":
			after.EnvironmentSHA256 = strings.Repeat("4", 64)
		}
		bundle := ProbeRecordBundle{Version: 1, SourceSchema: "go-probe-records-v1", SourceSHA256: "5439db31097c19d3b92969d5403c2c19dc3518cea4ed4c075df1a3830b8ef56f", RunRoot: profile.Root, Context: "owned_go", Records: []ProbeRecord{{Role: "profile", Data: viewBytes}, {Role: "owned", Data: ownedBytes}}, AfterProcess: &after, GoOwner: &ProbeGoOwner{Profile: profile, Step: step, CardSHA256: strings.Repeat("3", 64)}}
		raw, _ := json.Marshal(bundle)
		if row.Fault == "" {
			frameGoAdmission = bytes.Clone(raw)
		}
		report, err := admitProbeRecords(raw, probeRecordsCurrent)
		if (err != nil) != row.Error || !row.Error && (report.Status != "ADMITTED" || report.LiveOwnership) {
			t.Fatalf("%s saved Flatpak admission: %v", row.Name, err)
		}
	}
	for _, row := range flatpakFixture.SelectorCases {
		root := t.TempDir()
		processRoot := filepath.Join(root, "proc", "421")
		if err := os.MkdirAll(processRoot, 0700); err != nil {
			t.Fatal(err)
		}
		state, comm, executable, argv, notBefore := "S", "pcsx2-qt\n", "native-build", "pcsx2-qt\x00", uint64(100)
		switch row.Fault {
		case "build":
			executable = "launcher-build"
		case "argv":
			argv = "flatpak\x00"
		case "birth":
			notBefore = 124
		case "unrelated":
			comm = "unrelated\n"
		case "zombie":
			state = "Z"
		}
		for name, data := range map[string]string{"stat": fmt.Sprintf("421 (pcsx2-qt) %s %s123 0\n", state, strings.Repeat("0 ", 18)), "comm": comm, "exe": executable, "cmdline": argv, "environ": "XDG_RUNTIME_DIR=/tmp/fixture-runtime\x00"} {
			if err := os.WriteFile(filepath.Join(processRoot, name), []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if row.Fault == "comm-link" || row.Fault == "environ-link" {
			name := strings.TrimSuffix(row.Fault, "-link")
			if err := os.Remove(filepath.Join(processRoot, name)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("stat", filepath.Join(processRoot, name)); err != nil {
				t.Fatal(err)
			}
		}
		runtime := ProbeMemoryRuntime{Provenance: "synthetic_flatpak", Root: root}
		if row.Fault == "slot-custom" || row.Fault == "slot-stale" {
			runtime.PINESlot = 28012
		}
		if row.Fault == "slot-default" {
			runtime.PINESlot = 28011
		}
		build := fmt.Sprintf("%x", sha256.Sum256([]byte("native-build")))
		matched, unqualified, err := selectProbeProcesses(runtime, []int{421}, build, []string{"pcsx2-qt"}, notBefore)
		if (err != nil) != row.Error || len(matched) != row.Matched || len(unqualified) != row.Unqualified {
			t.Fatalf("%s selector: matched=%d unqualified=%d err=%v", row.Name, len(matched), len(unqualified), err)
		}
		socketName := "/tmp/fixture-runtime/pcsx2.sock"
		if runtime.PINESlot != 0 && runtime.PINESlot != 28011 {
			socketName += ".28012"
		}
		if len(matched) > 0 && (matched[0].PINESocket != socketName || matched[0].PINESlot != runtime.PINESlot || len(matched[0].EnvironmentSHA256) != 64) {
			t.Fatal("synthetic native namespace facts missing")
		}
		if len(matched) > 0 {
			expected := matched[0]
			check := runtime
			if row.Fault == "slot-stale" {
				check.PINESlot = 28013
			}
			_, err := observeProbeProcess(check, 421, &expected, build)
			if (err != nil) != (row.Fault == "slot-stale") {
				t.Fatal("saved PINE slot recheck", row.Name, err)
			}
			if row.Fault == "slot-custom" {
				direct := expected
				direct.PINESocket = ""
				if _, err := observeProbeProcess(ProbeMemoryRuntime{Provenance: "synthetic_peer", Root: root}, 421, &direct, build); err == nil {
					t.Fatal("direct process invented a Flatpak PINE slot")
				}
			}
		}
		processes := ProbeLifecycleProcesses{Launched: true, Candidates: matched, Unqualified: unqualified}
		if _, err := terminateProbeProcesses(&processes, runtime, build, time.Millisecond, nil); err == nil || !strings.Contains(err.Error(), "never authorize signaling") || processes.CleanupAttempts != 0 {
			t.Fatal("synthetic facts crossed signaling boundary", err)
		}
	}
	captureData, err := os.ReadFile("testdata/probe-capture.json")
	if err != nil {
		t.Fatal(err)
	}
	var captureFixture struct {
		Profile  ProbeCaptureProfile
		Receipt  json.RawMessage
		ImageHex string `json:"image_hex"`
		Cases    []struct {
			Name, Fault, Error    string
			Capture               bool
			Ordinary              bool
			Managed               bool
			Calls                 int
			Mode                  uint16
			Failure               ProbeCaptureFailureKind
			Status, Reason        string
			CaptureID             string `json:"capture_id"`
			Expected              map[string]json.RawMessage
			OmitExpected          []string        `json:"omit_expected"`
			NoGuide               bool            `json:"no_guide"`
			NoPersist             bool            `json:"no_persist"`
			ExpectedMemoryDecoded json.RawMessage `json:"expected_memory_decoded"`
		}
		LinkCases []struct{ Name, Status, Error, Mutate string } `json:"link_cases"`
	}
	if err := json.Unmarshal(captureData, &captureFixture); err != nil {
		t.Fatal(err)
	}
	originalPNG, err := hex.DecodeString(captureFixture.ImageHex)
	if err != nil {
		t.Fatal(err)
	}
	peerCases := []struct {
		Name, Fault, Error    string
		Capture               bool
		Ordinary              bool
		Managed               bool
		Calls                 int
		Mode                  uint16
		Failure               ProbeCaptureFailureKind
		Status, Reason        string
		CaptureID             string `json:"capture_id"`
		Expected              map[string]json.RawMessage
		OmitExpected          []string        `json:"omit_expected"`
		NoGuide               bool            `json:"no_guide"`
		NoPersist             bool            `json:"no_persist"`
		ExpectedMemoryDecoded json.RawMessage `json:"expected_memory_decoded"`
	}{
		{Name: "fragmented peer"},
		{Name: "peer wrong length", Fault: "length", Error: "unexpected probe packet length"},
		{Name: "peer failed status", Fault: "status", Error: "probe memory read failed"},
		{Name: "peer short packet", Fault: "short", Error: "incomplete probe packet:"},
		{Name: "peer timeout", Fault: "timeout", Error: "incomplete probe packet:"},
		{Name: "stale process before read", Fault: "stale_before", Error: "probe runtime process identity is stale"},
		{Name: "stale process after read", Fault: "stale_after", Error: "probe runtime process identity is stale"},
		{Name: "session changed after read", Fault: "receipt_after", Error: "probe runtime admitted session evidence changed"},
		{Name: "build changed after read", Fault: "build_after", Error: "probe runtime executable build differs"},
		{Name: "plan image differs, live", Fault: "image", Error: "probe memory plan image differs from the session image"},
		{Name: "recorded requests with a runtime", Fault: "recorded_requests", Error: "runtime acquisition must not supply saved replies or recorded requests"},
	}
	peerCases = append(peerCases, captureFixture.Cases...)
	compatibility := captureFixture.Cases[0]
	compatibility.Name, compatibility.Fault = "admitted GUIDE ACK crosses the controller work cutoff", "capture_ack_after_cutoff"
	peerCases = append(peerCases, compatibility)
	compatibility = captureFixture.Cases[0]
	compatibility.Name, compatibility.Fault = "unmanaged capture in search-only lock parent", "capture_search_only_parent"
	peerCases = append(peerCases, compatibility)
	compatibility = captureFixture.Cases[0]
	compatibility.Name, compatibility.Fault = "positive checkpoint ignores ordinary-only field types", "capture_positive_extra_types"
	peerCases = append(peerCases, compatibility)
	compatibility = captureFixture.Cases[0]
	compatibility.Name, compatibility.Fault = "raw output-directory mode change retains existing behavior", "capture_output_mode"
	peerCases = append(peerCases, compatibility)
	for _, row := range []struct {
		Name, Fault, Error string
	}{
		{Name: "ordinary original PNG acquisition"},
		{Name: "ordinary missing profile checkpoint", Fault: "ordinary_profile_missing", Error: "missing required object key"},
		{Name: "ordinary null profile checkpoint", Fault: "ordinary_profile_null", Error: "input must omit unused fields instead of null"},
		{Name: "ordinary missing event checkpoint", Fault: "ordinary_event_missing", Error: "capture source event identity differs"},
		{Name: "ordinary null event checkpoint", Fault: "ordinary_event_null", Error: "capture source event identity differs"},
		{Name: "ordinary negative checkpoint", Fault: "ordinary_negative", Error: "capture requires stable ID and bounded source event slice"},
		{Name: "ordinary kind with positive checkpoint", Fault: "ordinary_positive", Error: "ordinary capture requires explicit checkpoint zero"},
		{Name: "ordinary old event kind at zero", Fault: "ordinary_wrong_kind", Error: "ordinary capture source kind or capture ID differs"},
		{Name: "ordinary wrong capture ID", Fault: "ordinary_wrong_id", Error: "ordinary capture source kind or capture ID differs"},
		{Name: "ordinary missing capture ID", Fault: "ordinary_missing_id", Error: "ordinary capture source kind or capture ID differs"},
		{Name: "ordinary bad timestamp", Fault: "ordinary_bad_time", Error: "ordinary capture source time differs"},
		{Name: "ordinary missing timestamp", Fault: "ordinary_missing_time", Error: "ordinary capture source time differs"},
		{Name: "ordinary wrong event ID", Fault: "ordinary_wrong_event_id", Error: "capture source event identity differs"},
	} {
		ordinary := captureFixture.Cases[0]
		ordinary.Name, ordinary.Fault, ordinary.Ordinary = row.Name, row.Fault, true
		if row.Fault != "" {
			ordinary.Error, ordinary.NoGuide, ordinary.NoPersist = row.Error, true, true
		}
		peerCases = append(peerCases, ordinary)
	}
	for _, ordinary := range captureFixture.Cases {
		if ordinary.Fault == "capture_no_image" {
			ordinary.Name, ordinary.Ordinary = "ordinary unavailable acquisition", true
			peerCases = append(peerCases, ordinary)
		}
	}
	for _, row := range []struct {
		Name, Fault, Error, Status, Reason string
		Mode                               uint16
		Calls                              int
		NoGuide                            bool
		Failure                            ProbeCaptureFailureKind
	}{
		{Name: "managed repeated mode-zero tags without UI", Calls: 2, Status: "SAMPLED"},
		{Name: "managed non-gameplay tags without player", Mode: 65535, Status: "SAMPLED"},
		{Name: "managed stopped synthetic process state", Fault: "managed_stopped", Mode: 120, Status: "SAMPLED"},
		{Name: "managed wrong request address", Fault: "managed_address", Error: "managed capture tag requests differ from source", NoGuide: true, Failure: probeCaptureAuthority},
		{Name: "managed extra decoder", Fault: "managed_decoder", Error: "managed capture requires ordinary admitted Go epoch and canonical tag plan", NoGuide: true, Failure: probeCaptureAuthority},
		{Name: "managed legacy records reject Go owner", Fault: "managed_legacy_go_owner", Error: "legacy probe records must not contain Go ownership", NoGuide: true, Failure: probeCaptureAuthority},
		{Name: "managed synthetic rejects saved Go provenance", Fault: "managed_go_synthetic", Error: "managed synthetic fixture requires legacy admission without Go ownership", NoGuide: true, Failure: probeCaptureAuthority},
		{Name: "managed positive checkpoint", Fault: "ordinary_positive", Error: "managed capture requires ordinary admitted Go epoch and canonical tag plan", NoGuide: true, Failure: probeCaptureAuthority},
		{Name: "managed missing ordinary event ID", Fault: "ordinary_missing_id", Error: "ordinary capture source kind or capture ID differs", NoGuide: true, Failure: probeCaptureAuthority},
		{Name: "managed snapshot outside admitted data root", Fault: "managed_snapshot_root", Error: "capture snapshot root differs from admitted native data root", NoGuide: true, Failure: probeCaptureAuthority},
		{Name: "managed wrong owned backend peer", Fault: "managed_wrong_peer", Status: "REFUSED", Reason: "capture backend is not the declared owned peer", NoGuide: true, Failure: probeCaptureAuthority},
		{Name: "managed unsupported PNG mode preserved", Fault: "managed_palette", Status: "UNKNOWN", Reason: "managed normalization supports only8-bit Gray/RGB/RGBA PNG", Failure: probeCaptureObservation},
		{Name: "managed normalization capacity preserved", Fault: "managed_intermediate", Status: "UNKNOWN", Reason: "managed normalization capacity: resize intermediate exceeds bounds", Failure: probeCaptureResource},
		{Name: "managed PNG pixel capacity preserved", Fault: "managed_pixels", Status: "UNKNOWN", Reason: "fresh PNG exceeds pixel budget", Failure: probeCaptureResource},
		{Name: "managed partial PNG preserved", Fault: "capture_partial_timeout", Status: "UNKNOWN", Reason: "capture deadline expired without a complete stable PNG", Failure: probeCaptureAuthority},
		{Name: "managed absent PNG", Fault: "capture_no_image", Status: "UNKNOWN", Reason: "capture deadline expired without a complete stable PNG", Failure: probeCaptureAuthority},
		{Name: "managed uncertain GUIDE acknowledgement", Fault: "capture_bad_ack", Status: "UNKNOWN", Reason: "capture trigger acknowledgement unknown", Failure: probeCaptureAuthority},
		{Name: "managed late ambiguous PNG preserved", Fault: "capture_ambiguous", Status: "UNKNOWN", Reason: "ambiguous fresh snapshots", Failure: probeCaptureAuthority},
		{Name: "managed source log mutation preserved", Fault: "capture_changed_log", Status: "REFUSED", Reason: "capture source log changed", Failure: probeCaptureAuthority},
		{Name: "managed selected PNG mutation preserved", Fault: "capture_changed_image", Status: "REFUSED", Reason: "captured PNG changed before publication", Failure: probeCaptureAuthority},
		{Name: "managed cross-session capture refused", Fault: "capture_cross_session", Status: "REFUSED", Reason: "capture post-read: probe runtime admitted session evidence changed", Failure: probeCaptureAuthority},
		{Name: "managed native hardlink preserved", Fault: "managed_hardlink", Status: "REFUSED", Reason: "managed snapshot deletion authority is unavailable", Failure: probeCaptureAuthority},
		{Name: "managed frame tag drift unlinked", Fault: "managed_tag_drift", Status: "UNKNOWN", Reason: probeCaptureTagDrift, Failure: probeCaptureObservation},
		{Name: "managed authority takes precedence over tag drift", Fault: "managed_tag_log_drift", Status: "REFUSED", Reason: "capture source log changed", Failure: probeCaptureAuthority},
		{Name: "managed output directory loses private mode", Fault: "managed_output_mode", Status: "REFUSED", Reason: "managed capture root privacy changed", Failure: probeCaptureAuthority},
		{Name: "managed snapshot parent loses private mode", Fault: "managed_snapshot_parent_mode", Status: "REFUSED", Reason: "managed capture root privacy changed", Failure: probeCaptureAuthority},
	} {
		managed := captureFixture.Cases[0]
		managed.Name, managed.Fault, managed.Error = row.Name, row.Fault, row.Error
		managed.Status, managed.Reason = row.Status, row.Reason
		managed.Managed, managed.Ordinary, managed.NoPersist = true, true, true
		managed.Calls, managed.Mode, managed.Failure, managed.NoGuide = max(1, row.Calls), row.Mode, row.Failure, row.NoGuide
		peerCases = append(peerCases, managed)
	}
	// One peer goroutine services the same PINE packets and, for capture cases,
	// the fixed GUIDE service between the two sequential read batches.
	var frameCaptureBase json.RawMessage
	var ordinaryCaptureBase json.RawMessage
	var managedCaptureBase json.RawMessage
	var managedPNGBase []byte
	for _, test := range peerCases {
		root := t.TempDir()
		projectRoot := root
		if test.Managed {
			root = filepath.Join(projectRoot, "generated", "run")
			if err := os.MkdirAll(root, 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(root, 0700); err != nil {
			t.Fatal(err)
		}
		var plan ProbeMemoryBundle
		if err := json.Unmarshal(memoryFixture.Bundle, &plan); err != nil {
			t.Fatal(err)
		}
		replies := slices.Clone(plan.Replies)
		plan.Replies = nil
		if test.Managed {
			// Synthetic legacy admission remains synthetic, including its fake proc tree.
			plan.Admission = json.RawMessage(strings.ReplaceAll(string(plan.Admission), "/probe-project", projectRoot))
			plan.Requests = slices.Clone(plan.Requests[:3])
			replies = slices.Clone(replies[:3])
			for index := range plan.Requests {
				plan.Requests[index].ID = fmt.Sprintf("tag%d", index)
			}
			reply, err := hex.DecodeString(replies[0])
			if err != nil {
				t.Fatal(err)
			}
			binary.LittleEndian.PutUint16(reply[5:], test.Mode)
			replies[0] = hex.EncodeToString(reply)
			plan.Decoders = []ProbeMemoryDecoder{{ID: "source-tags", Kind: "frame_tags", Requests: []string{"tag0", "tag1", "tag2"}}}
			switch test.Fault {
			case "managed_address":
				address := uint32(0x56581e)
				plan.Requests[0].Address = &address
			case "managed_decoder":
				plan.Decoders = append(plan.Decoders, ProbeMemoryDecoder{ID: "extra", Kind: "scalar", Requests: []string{"tag0"}})
			case "managed_legacy_go_owner":
				var legacy, saved ProbeRecordBundle
				if json.Unmarshal(plan.Admission, &legacy) != nil || json.Unmarshal(frameGoAdmission, &saved) != nil || saved.GoOwner == nil {
					t.Fatal("managed incompatible ownership scaffold")
				}
				legacy.GoOwner = saved.GoOwner
				plan.Admission, err = json.Marshal(legacy)
				if err != nil {
					t.Fatal(err)
				}
			case "managed_go_synthetic":
				plan.Admission = bytes.Clone(frameGoAdmission)
			}
		}
		switch test.Fault {
		case "image":
			plan.ImageSHA256 = strings.Repeat("d", 64)
		case "recorded_requests":
			plan.RecordedRequests = []string{"09000000011c585600"}
		case "capture_scalar_only":
			plan.Decoders = []ProbeMemoryDecoder{{ID: "only-scalar", Kind: "scalar", Requests: []string{"high"}}}
		case "capture_unsupported_ui":
			plan.Decoders = []ProbeMemoryDecoder{{ID: "tags", Kind: "frame_tags", Requests: []string{"mode", "story", "week"}}, {ID: "bad-ui", Kind: "cursor", Requests: []string{"unaligned"}}}
		}
		if test.Capture {
			var document any
			if err := json.Unmarshal(plan.Admission, &document); err != nil {
				t.Fatal(err)
			}
			plan.Admission, err = json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
		}
		raw, err := json.Marshal(plan)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &plan); err != nil {
			t.Fatal(err)
		}
		owned, processRoot, statText := writeSyntheticPeerFiles(t, root, plan.Admission, test.Fault == "managed_stopped", test.Fault == "stale_before")
		var otherAdmission []byte
		if test.Fault == "capture_cross_session" {
			const otherSession = "112233445566778899aabbccddeeff00"
			otherAdmission = bytes.ReplaceAll(plan.Admission, []byte(strconv.Quote(owned.Session)), []byte(strconv.Quote(otherSession)))
			admitted, err := admitProbeRecords(otherAdmission, probeRecordsCurrent)
			if err != nil || admitted.Status != "recorded-cold-ready" || admitted.Session != otherSession || admitted.Session == owned.Session {
				t.Fatal(test.Name, "second session failed independent admission", err)
			}
		}
		listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(root, "peer.sock"), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		var padListener *net.UnixListener
		var heldLock *os.File
		profile := captureFixture.Profile
		profile.Memory = raw
		if test.Ordinary {
			profile.Checkpoint = 0
			if test.Fault == "ordinary_positive" {
				profile.Checkpoint = 1
			} else if test.Fault == "ordinary_negative" {
				profile.Checkpoint = -1
			}
		}
		if test.CaptureID != "" {
			profile.CaptureID = test.CaptureID
		}
		snapshots, output := filepath.Join(root, "snaps"), filepath.Join(root, "captures")
		if test.Fault == "capture_search_only_parent" {
			parent := filepath.Join(root, "lock-parent")
			if err := os.Mkdir(parent, 0300); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(parent, 0700) })
			snapshots = filepath.Join(parent, "snaps")
		}
		capturePNG := originalPNG
		if test.Managed {
			snapshots = filepath.Join(root, "profile", "PCSX2", "snaps")
			if test.Fault == "managed_snapshot_root" {
				snapshots = filepath.Join(root, "snaps")
			}
			if err := os.MkdirAll(filepath.Dir(snapshots), 0700); err != nil {
				t.Fatal(err)
			}
			profile.MaxSnapshotFiles, profile.MaxRetainedFiles, profile.MaxRetainedBytes = 2, 2, 1
			if test.Fault == "capture_ambiguous" {
				profile.MaxSnapshotFiles = 3
			}
			var source image.Image = &image.NRGBA{Pix: []byte{3, 0, 0, 0}, Stride: 4, Rect: image.Rect(0, 0, 1, 1)}
			switch test.Fault {
			case "managed_palette":
				source = image.NewPaletted(image.Rect(0, 0, 1, 1), color.Palette{color.NRGBA{R: 3, A: 255}})
			case "managed_intermediate":
				source = image.NewNRGBA(image.Rect(0, 0, 32, 2048))
				profile.MaxPixels, profile.MaxImageBytes = 1<<20, 16<<20
			case "managed_pixels":
				source = image.NewNRGBA(image.Rect(0, 0, 5, 5))
			}
			var encoded bytes.Buffer
			if err := png.Encode(&encoded, source); err != nil {
				t.Fatal(err)
			}
			capturePNG = encoded.Bytes()
		}
		var logData []byte
		if test.Capture {
			for _, path := range []string{snapshots, output} {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(snapshots, "old.png"), originalPNG, 0600); err != nil {
				t.Fatal(err)
			}
			var evidence map[string]any
			if err := json.Unmarshal(evidenceFixture.Bundle, &evidence); err != nil {
				t.Fatal(err)
			}
			for _, value := range evidence["events"].([]any) {
				event := value.(map[string]any)
				data := event["data"].(map[string]any)
				if int(data["event_id"].(float64)) == profile.EventID {
					if test.Fault == "capture_positive_extra_types" {
						data["capture_id"], data["time"] = map[string]any{"ordinary-only": true}, []any{123, false}
					}
					logData, err = json.Marshal(data)
					if err != nil {
						t.Fatal(err)
					}
					logData = append(logData, '\n')
				}
			}
			if test.Ordinary {
				event := map[string]any{"event": "go-frame-capture", "event_id": profile.EventID, "checkpoint": profile.Checkpoint, "capture_id": profile.CaptureID, "time": "2026-11-16T00:00:00+0000"}
				switch test.Fault {
				case "ordinary_event_missing":
					delete(event, "checkpoint")
				case "ordinary_event_null":
					event["checkpoint"] = nil
				case "ordinary_wrong_kind":
					event["event"] = "save-complete"
				case "ordinary_wrong_id":
					event["capture_id"] = "another-capture"
				case "ordinary_missing_id":
					delete(event, "capture_id")
				case "ordinary_bad_time":
					event["time"] = "not-a-source-timestamp"
				case "ordinary_missing_time":
					delete(event, "time")
				case "ordinary_wrong_event_id":
					event["event_id"] = profile.EventID + 1
				}
				logData, err = json.Marshal(event)
				if err != nil {
					t.Fatal(err)
				}
				logData = append(logData, '\n')
			}
			if len(logData) == 0 {
				t.Fatal("missing literal capture source event")
			}
			profile.LogBytes = len(logData)
			profile.LogSHA256 = fmt.Sprintf("%x", sha256.Sum256(logData))
			carrier := append(make([]byte, profile.LogOffset), logData...)
			if err := os.WriteFile(filepath.Join(root, "events.jsonl"), carrier, 0600); err != nil {
				t.Fatal(err)
			}
			if test.Fault == "capture_partial_timeout" || test.Fault == "capture_no_image" {
				profile.CaptureTimeoutMS = 200
			}
			if test.Fault == "capture_capacity" {
				profile.MaxRetainedBytes = 100
			}
			if test.Fault == "capture_lock_timeout" {
				profile.LockTimeoutMS = 30
			}
			if test.Fault == "capture_separate_budgets" || test.Fault == "capture_lock_timeout" {
				heldLock, err = os.OpenFile(filepath.Join(root, "capture.lock"), os.O_CREATE|os.O_RDWR, 0600)
				if err != nil {
					t.Fatal(err)
				}
				if err := lockProbeFile(heldLock, true); err != nil {
					t.Fatal(err)
				}
			}
			padListener, err = net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(root, "pad.sock"), Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
		}
		peerResult := make(chan error, 1)
		guideCutoff := make(chan time.Time, 1)
		var guideCommands []string
		memoryPackets := 0
		go func() {
			defer close(peerResult)
			if heldLock != nil {
				time.Sleep(650 * time.Millisecond)
				_ = lockProbeFile(heldLock, false)
			}
			rounds := 1
			if test.Capture {
				rounds = 2 * max(1, test.Calls)
			}
			for round := 0; round < rounds; round++ {
				connection, err := listener.AcceptUnix()
				if err != nil {
					if test.Fault == "stale_before" || test.Fault == "image" || test.Fault == "recorded_requests" || test.NoGuide || (test.Fault == "capture_cross_session" && round == 1 && errors.Is(err, net.ErrClosed)) {
						peerResult <- nil
					} else {
						peerResult <- err
					}
					return
				}
				defer connection.Close()
				_ = connection.SetDeadline(time.Now().Add(time.Second))
				for index, request := range plan.Requests {
					packet := make([]byte, 9)
					if _, err := io.ReadFull(connection, packet); err != nil {
						peerResult <- err
						return
					}
					memoryPackets++
					if binary.LittleEndian.Uint32(packet) != 9 || packet[4] != *request.Opcode || binary.LittleEndian.Uint32(packet[5:]) != *request.Address {
						peerResult <- fmt.Errorf("wrong request packet %x", packet)
						return
					}
					reply, err := hex.DecodeString(replies[index])
					if err != nil {
						peerResult <- err
						return
					}
					if test.Managed && round%2 == 1 && index == 0 && (test.Fault == "managed_tag_drift" || test.Fault == "managed_tag_log_drift") {
						binary.LittleEndian.PutUint16(reply[5:], test.Mode+1)
					}
					if index == 0 {
						switch test.Fault {
						case "length":
							reply[0]--
							_, err = connection.Write(reply[:4])
							peerResult <- err
							return
						case "status":
							reply[4] = 1
							_, err = connection.Write(reply)
							peerResult <- err
							return
						case "short":
							_, err = connection.Write(reply[:len(reply)-1])
							peerResult <- err
							return
						case "timeout":
							time.Sleep(60 * time.Millisecond)
							peerResult <- nil
							return
						}
					}
					if index == len(plan.Requests)-1 {
						switch test.Fault {
						case "stale_after":
							err = os.WriteFile(filepath.Join(processRoot, "stat"), []byte(strings.Replace(statText, fmt.Sprintf("%d 0\n", owned.Starttime), fmt.Sprintf("%d 0\n", owned.Starttime+1), 1)), 0600)
						case "receipt_after":
							err = os.WriteFile(filepath.Join(root, "records.json"), []byte("{}"), 0600)
						case "build_after":
							err = os.WriteFile(filepath.Join(processRoot, "exe"), []byte("different-build"), 0600)
						}
						if round%2 == 1 {
							switch test.Fault {
							case "capture_changed_log":
								err = os.WriteFile(filepath.Join(root, "events.jsonl"), []byte("changed"), 0600)
							case "capture_changed_image":
								err = os.WriteFile(filepath.Join(snapshots, "new.png"), []byte("changed"), 0600)
							case "capture_ambiguous":
								err = os.WriteFile(filepath.Join(snapshots, "other.png"), originalPNG, 0600)
							case "managed_tag_log_drift":
								err = os.WriteFile(filepath.Join(root, "events.jsonl"), []byte("changed"), 0600)
							case "capture_output_mode", "managed_output_mode":
								err = os.Chmod(output, 0755)
							case "managed_snapshot_parent_mode":
								err = os.Chmod(filepath.Dir(snapshots), 0755)
							}
						}
						if err != nil {
							peerResult <- err
							return
						}
					}
					for _, fragment := range [][]byte{reply[:2], reply[2:4], reply[4:]} {
						if _, err := io.Copy(connection, bytes.NewReader(fragment)); err != nil {
							peerResult <- err
							return
						}
					}
				}
				if test.Capture && round%2 == 0 {
					if test.NoGuide {
						peerResult <- nil
						return
					}
					pad, err := padListener.AcceptUnix()
					if err != nil {
						peerResult <- err
						return
					}
					_ = pad.SetDeadline(time.Now().Add(time.Second))
					command := make([]byte, len("tap GUIDE 0.05"))
					if _, err := io.ReadFull(pad, command); err != nil {
						_ = pad.Close()
						peerResult <- err
						return
					}
					guideCommands = append(guideCommands, string(command))
					if string(command) != "tap GUIDE 0.05" {
						_ = pad.Close()
						peerResult <- fmt.Errorf("unexpected capture command %q", command)
						return
					}
					ack := "ok"
					if test.Fault == "capture_ack_after_cutoff" {
						time.Sleep(time.Until(<-guideCutoff) + 10*time.Millisecond)
					}
					if test.Fault == "capture_bad_ack" {
						ack = "no"
					}
					_, err = io.WriteString(pad, ack)
					_ = pad.Close()
					if err != nil {
						peerResult <- err
						return
					}
					if test.Fault == "capture_bad_ack" || test.Fault == "capture_no_image" {
						peerResult <- nil
						return
					}
					if test.Fault == "capture_separate_budgets" {
						time.Sleep(650 * time.Millisecond)
					}
					data := capturePNG
					if test.Fault == "capture_cross_session" {
						// Replace A after its GUIDE ACK and before exposing the PNG for the post-read.
						if err := os.WriteFile(filepath.Join(root, "records.json"), otherAdmission, 0600); err != nil {
							peerResult <- err
							return
						}
					}
					if test.Fault == "capture_partial_timeout" || test.Fault == "capture_partial_then_complete" {
						data = capturePNG[:8]
					}
					if err := os.WriteFile(filepath.Join(snapshots, "new.png"), data, 0600); err != nil {
						peerResult <- err
						return
					}
					if test.Fault == "managed_hardlink" {
						if err := os.Link(filepath.Join(snapshots, "new.png"), filepath.Join(root, "native-alias.bin")); err != nil {
							peerResult <- err
							return
						}
					}
					if test.Fault == "capture_partial_timeout" {
						peerResult <- nil
						return
					}
					if test.Fault == "capture_partial_then_complete" {
						time.Sleep(30 * time.Millisecond)
						if err := os.WriteFile(filepath.Join(snapshots, "new.png"), originalPNG, 0600); err != nil {
							peerResult <- err
							return
						}
					}
				}
			}
			peerResult <- nil
		}()
		timeout := 1000
		if test.Fault == "timeout" {
			timeout = 20
		}
		memoryRuntime := ProbeMemoryRuntime{Provenance: "synthetic_peer", Root: root, TimeoutMS: timeout}
		runtimeRaw, err := json.Marshal(memoryRuntime)
		if err != nil {
			t.Fatal(err)
		}
		var report ProbeMemoryReport
		var captured ProbeCaptureReceipt
		var managed ProbeFrameSample
		var readErr error
		callStart := time.Now()
		if test.Capture {
			for attempt := 0; attempt < max(1, test.Calls); attempt++ {
				if attempt > 0 {
					profile.CaptureID = fmt.Sprintf("managed-repeat-%d", attempt)
					profile.EventID++
					logData, err = json.Marshal(ProbeCaptureEvent{Event: probeOrdinaryFrameEventKind, EventID: profile.EventID, Checkpoint: &profile.Checkpoint, CaptureID: profile.CaptureID, Time: "2026-11-16T00:00:00+0000"})
					if err != nil {
						t.Fatal(err)
					}
					logData = append(logData, '\n')
					profile.LogBytes, profile.LogSHA256 = len(logData), fmt.Sprintf("%x", sha256.Sum256(logData))
					if err := os.WriteFile(filepath.Join(root, "events.jsonl"), append(make([]byte, profile.LogOffset), logData...), 0600); err != nil {
						t.Fatal(err)
					}
				}
				profileRaw, err := json.Marshal(profile)
				if err != nil {
					t.Fatal(err)
				}
				if test.Fault == "ordinary_profile_missing" || test.Fault == "ordinary_profile_null" {
					var document map[string]json.RawMessage
					if json.Unmarshal(profileRaw, &document) != nil {
						t.Fatal("ordinary profile fixture")
					}
					if test.Fault == "ordinary_profile_missing" {
						delete(document, "checkpoint")
					} else {
						document["checkpoint"] = json.RawMessage(`null`)
					}
					profileRaw, err = json.Marshal(document)
					if err != nil {
						t.Fatal(err)
					}
				}
				backendPID := os.Getpid()
				if test.Fault == "managed_wrong_peer" {
					backendPID++
				}
				captureRuntime, err := json.Marshal(ProbeCaptureRuntime{Memory: memoryRuntime, Snapshots: snapshots, Output: output, BackendPID: backendPID})
				if err != nil {
					t.Fatal(err)
				}
				if test.Fault == "" && !test.Managed {
					profilePath, runtimePath := filepath.Join(root, "capture-profile.json"), filepath.Join(root, "capture-runtime.json")
					if err := os.WriteFile(profilePath, profileRaw, 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(runtimePath, captureRuntime, 0600); err != nil {
						t.Fatal(err)
					}
					var cli bytes.Buffer
					readErr = run([]string{"--probe-capture", profilePath, "--probe-capture-runtime", runtimePath}, &cli)
					if readErr == nil {
						readErr = json.Unmarshal(cli.Bytes(), &captured)
					}
				} else {
					var outputSample *ProbeFrameSample
					if test.Managed {
						managed = ProbeFrameSample{Normalized: image.NewNRGBA(image.Rect(0, 0, 1, 1)), Sample: []byte{255}, Facts: ProbeFrameComparisonResult{Status: "poison"}}
						outputSample = &managed
					}
					var timing *ProbeLifecycleTiming
					if test.Fault == "capture_ack_after_cutoff" {
						timing = &ProbeLifecycleTiming{workDeadline: time.Now().Add(400 * time.Millisecond)}
						guideCutoff <- timing.workDeadline
					}
					captured, readErr = captureProbeEvidence(profileRaw, captureRuntime, outputSample, nil, timing)
					if test.Managed {
						if readErr != nil || captured.Status != "SAMPLED" {
							if !reflect.DeepEqual(managed, ProbeFrameSample{}) {
								t.Fatal(test.Name, "failed managed transaction retained poisoned/usable carrier")
							}
						} else {
							sourceRGB := []byte{3, 0, 0}
							if !bytes.Equal(managed.OriginalPNG, capturePNG) {
								t.Fatal(test.Name, "managed witness carrier differs from exact input bytes")
							}
							managedCaptureBase, _ = json.Marshal(captured)
							managedPNGBase = bytes.Clone(managed.OriginalPNG)
							if managed.Normalized == nil || managed.Normalized.Bounds() != image.Rect(0, 0, 640, 480) || !bytes.Equal(managed.Normalized.Pix, bytes.Repeat([]byte{3, 0, 0, 255}, 640*480)) || !bytes.Equal(managed.Sample, bytes.Repeat(sourceRGB, 64*48)) {
								t.Fatal(test.Name, "managed hidden-RGB normalization/sample differs")
							}
							if managed.Facts.Status != "AVAILABLE" || managed.Facts.CaptureID != profile.CaptureID || managed.Facts.SourceRGBSHA256 != fmt.Sprintf("%x", sha256.Sum256(sourceRGB)) || managed.Facts.NormalizedRGBSHA256 != fmt.Sprintf("%x", sha256.Sum256(bytes.Repeat(sourceRGB, 640*480))) || managed.Facts.ComparisonRGBSHA256 != fmt.Sprintf("%x", sha256.Sum256(bytes.Repeat(sourceRGB, 64*48))) || managed.Facts.MeanRGBDifference != nil || managed.Facts.SumAbsRGB != nil {
								t.Fatal(test.Name, "managed independent constant RGB hashes or comparison-free facts differ")
							}
							if _, err := os.Lstat(filepath.Join(snapshots, "new.png")); !os.IsNotExist(err) {
								t.Fatal(test.Name, "successful transient source remains before next transaction", err)
							}
						}
						entries, err := os.ReadDir(output)
						if err != nil || len(entries) != 0 {
							t.Fatal(test.Name, "managed transaction wrote raw output files", err)
						}
					}
				}
			}
		} else {
			report, readErr = readProbeMemory(raw, runtimeRaw)
		}
		callEnd := time.Now()
		_ = listener.Close()
		if padListener != nil {
			_ = padListener.Close()
		}
		peerErr := <-peerResult
		// The peer sends once; channel closure joins its deferred cleanup.
		<-peerResult
		if heldLock != nil {
			_ = heldLock.Close()
		}
		if peerErr != nil {
			t.Fatal(test.Name, "peer failed", peerErr)
		}
		if test.Error != "" {
			if readErr == nil || !strings.HasPrefix(readErr.Error(), test.Error) {
				t.Fatalf("%s: got %v, want prefix %q", test.Name, readErr, test.Error)
			}
			if test.Managed && (captured.ManagedFailure != test.Failure || !reflect.DeepEqual(managed, ProbeFrameSample{})) {
				t.Fatal(test.Name, "managed preflight failure classification/carrier differs")
			}
			if len(report.Observations) != 0 || len(guideCommands) != 0 {
				t.Fatal(test.Name, "failed preflight returned observations or triggered GUIDE")
			}
			if (test.Fault == "image" || test.Fault == "recorded_requests") && memoryPackets != 0 {
				t.Fatal(test.Name, "a plan refused before the read still sent packets")
			}
			if test.Ordinary {
				entries, err := os.ReadDir(output)
				if err != nil || len(entries) != 0 || memoryPackets != 0 || captured.GuideCommand != "" || captured.MemoryBefore != nil || captured.MemoryAfter != nil {
					t.Fatal(test.Name, "malformed ordinary request caused effects", err)
				}
			}
			continue
		}
		if readErr != nil {
			t.Fatal(test.Name, readErr)
		}
		if test.Fault == "capture_output_mode" || test.Fault == "managed_output_mode" || test.Fault == "managed_snapshot_parent_mode" {
			directory := output
			if test.Fault == "managed_snapshot_parent_mode" {
				directory = filepath.Dir(snapshots)
			}
			info, err := os.Lstat(directory)
			if err != nil || info.Mode().Perm() != 0755 {
				t.Fatal(test.Name, "controlled directory mutation did not occur", err)
			}
			if err := os.Chmod(directory, 0700); err != nil {
				t.Fatal(err)
			}
		}
		var expectedMemory struct {
			Observations []ProbeMemoryObservation
			Decoded      []ProbeMemoryDecoded
		}
		if err := json.Unmarshal(memoryFixture.Expected, &expectedMemory); err != nil {
			t.Fatal(err)
		}
		if len(test.ExpectedMemoryDecoded) != 0 {
			expectedMemory.Decoded = nil // A shorter oracle must not retain old optional fields.
			if err := json.Unmarshal(test.ExpectedMemoryDecoded, &expectedMemory.Decoded); err != nil {
				t.Fatal(err)
			}
		}
		if !test.Capture {
			if report.Provenance != "synthetic_peer" || report.ProcessGuarded || !reflect.DeepEqual(report.Observations, expectedMemory.Observations) || !reflect.DeepEqual(report.Decoded, expectedMemory.Decoded) {
				t.Fatal(test.Name, "peer report or provenance differs")
			}
			continue
		}
		if test.NoGuide && (len(guideCommands) != 0 || captured.GuideCommand != "") || !test.NoGuide && (len(guideCommands) != max(1, test.Calls) || guideCommands[0] != "tap GUIDE 0.05") {
			t.Fatal(test.Name, "capture trigger count or command differs")
		}
		if captured.Status != test.Status || captured.Reason != test.Reason {
			t.Fatalf("%s: outcome %s/%s, want %s/%s", test.Name, captured.Status, captured.Reason, test.Status, test.Reason)
		}
		if test.Fault == "capture_cross_session" {
			current, err := os.ReadFile(filepath.Join(root, "records.json"))
			if err != nil || !bytes.Equal(current, otherAdmission) {
				t.Fatal(test.Name, "runtime receipt differs from admitted second session", err)
			}
			if captured.MemoryBefore == nil || captured.MemoryBefore.Session != owned.Session || captured.GuideAckHex != "6f6b" || captured.MemoryAfter != nil || memoryPackets != len(plan.Requests) {
				t.Fatal(test.Name, "expected only session A's pre-read and acknowledged GUIDE", memoryPackets)
			}
			source, err := os.ReadFile(filepath.Join(snapshots, "new.png"))
			if err != nil || !bytes.Equal(source, capturePNG) || !captured.SnapshotPreserved || captured.ImagePath != "" {
				t.Fatal(test.Name, "cross-session snapshot was changed or promoted", err)
			}
		}
		started, startErr := time.Parse(time.RFC3339Nano, captured.StartedAt)
		finished, finishErr := time.Parse(time.RFC3339Nano, captured.FinishedAt)
		if startErr != nil || finishErr != nil || started.Before(callStart) || finished.After(callEnd) || finished.Before(started) {
			t.Fatal(test.Name, "capture timing envelope differs")
		}
		old, err := os.ReadFile(filepath.Join(snapshots, "old.png"))
		if err != nil || !bytes.Equal(old, originalPNG) {
			t.Fatal(test.Name, "preexisting snapshot changed")
		}
		if test.Managed {
			encoded, err := json.Marshal(captured)
			if err != nil || bytes.Contains(encoded, []byte(`"managed_failure"`)) || captured.Provenance != "synthetic_peer" || captured.ImagePath != "" || captured.ManagedFailure != test.Failure {
				t.Fatal(test.Name, "transient receipt classification/provenance/raw-output contract differs", err)
			}
			if captured.Status == "SAMPLED" {
				if captured.SnapshotPreserved || captured.ImageSHA256 != fmt.Sprintf("%x", sha256.Sum256(capturePNG)) || captured.ImageBytes != int64(len(capturePNG)) || captured.Width != 1 || captured.Height != 1 || captured.MemoryBefore == nil || captured.MemoryAfter == nil {
					t.Fatal(test.Name, "transient receipt source identity or completed guards differ")
				}
				for _, observed := range []*ProbeMemoryReport{captured.MemoryBefore, captured.MemoryAfter} {
					if observed.Provenance != "synthetic_peer" || observed.ProcessGuarded || len(observed.Observations) != 3 || len(observed.Decoded) != 1 || observed.Decoded[0].ID != "source-tags" || observed.Decoded[0].Kind != "frame_tags" || !slices.Equal(observed.Decoded[0].FrameTags, []uint64{uint64(test.Mode), 11, 7}) {
						t.Fatal(test.Name, "managed tags-only transaction gained a player/native requirement or claim")
					}
				}
				if memoryPackets != 6*max(1, test.Calls) {
					t.Fatal(test.Name, "managed transaction did not repeat fresh before/after reads")
				}
			} else {
				wantPreserved := test.Fault != "managed_tag_drift"
				if captured.SnapshotPreserved != wantPreserved || !reflect.DeepEqual(managed, ProbeFrameSample{}) {
					t.Fatal(test.Name, "failed transient transaction preservation or sample contract differs")
				}
				source, err := os.ReadFile(filepath.Join(snapshots, "new.png"))
				switch test.Fault {
				case "capture_no_image", "capture_bad_ack", "managed_wrong_peer", "managed_tag_drift":
					if !os.IsNotExist(err) {
						t.Fatal(test.Name, "fixture unexpectedly kept a PNG", err)
					}
				case "capture_partial_timeout":
					if err != nil || !bytes.Equal(source, capturePNG[:8]) {
						t.Fatal(test.Name, "managed failed partial was removed or changed", err)
					}
				case "capture_changed_image":
					if err != nil || string(source) != "changed" {
						t.Fatal(test.Name, "managed rejected changed source was removed", err)
					}
				default:
					if err != nil || !bytes.Equal(source, capturePNG) {
						t.Fatal(test.Name, "managed unsuccessful source was removed or changed", err)
					}
				}
			}
			continue
		}
		if !slices.Contains(test.OmitExpected, "memory_before") && (captured.MemoryBefore == nil || !reflect.DeepEqual(captured.MemoryBefore.Decoded, expectedMemory.Decoded)) {
			actualDecoded, _ := json.Marshal(captured.MemoryBefore)
			expectedDecoded, _ := json.Marshal(expectedMemory.Decoded)
			t.Fatal(test.Name, "capture lacks original typed oracle", string(actualDecoded), string(expectedDecoded))
		}
		if captured.MemoryAfter != nil && !reflect.DeepEqual(captured.MemoryAfter.Decoded, expectedMemory.Decoded) {
			t.Fatal(test.Name, "post capture typed oracle differs")
		}
		var expected map[string]any
		decoder := json.NewDecoder(bytes.NewReader(captureFixture.Receipt))
		decoder.UseNumber()
		if err := decoder.Decode(&expected); err != nil {
			t.Fatal(err)
		}
		for key, value := range test.Expected {
			var decoded any
			decoder = json.NewDecoder(bytes.NewReader(value))
			decoder.UseNumber()
			if err := decoder.Decode(&decoded); err != nil {
				t.Fatal(err)
			}
			expected[key] = decoded
		}
		expected["status"], expected["started_at"], expected["finished_at"] = test.Status, captured.StartedAt, captured.FinishedAt
		if test.Reason != "" {
			expected["reason"] = test.Reason
		}
		expected["build_sha256"] = plan.BuildSHA256
		expected["log_sha256"] = profile.LogSHA256
		expected["log_hex"] = hex.EncodeToString(logData)
		if test.Ordinary {
			expected["checkpoint"] = json.Number("0")
		}
		for _, key := range test.OmitExpected {
			delete(expected, key)
		}
		for _, item := range []struct {
			Key   string
			Value *ProbeMemoryReport
		}{{"memory_before", captured.MemoryBefore}, {"memory_after", captured.MemoryAfter}} {
			if slices.Contains(test.OmitExpected, item.Key) {
				if item.Value != nil {
					t.Fatal(test.Name, "unexpected typed observation after incomplete acquisition")
				}
				continue
			}
			if item.Value == nil {
				t.Fatal(test.Name, "required typed observation is absent")
			}
			var value map[string]any
			decoder = json.NewDecoder(bytes.NewReader(memoryFixture.Expected))
			decoder.UseNumber()
			if err := decoder.Decode(&value); err != nil {
				t.Fatal(err)
			}
			value["provenance"] = "synthetic_peer"
			value["bundle_sha256"] = fmt.Sprintf("%x", sha256.Sum256(raw))
			value["session_evidence_sha256"] = fmt.Sprintf("%x", sha256.Sum256(plan.Admission))
			if len(test.ExpectedMemoryDecoded) != 0 {
				var expectedDecoded any
				decoder = json.NewDecoder(bytes.NewReader(test.ExpectedMemoryDecoded))
				decoder.UseNumber()
				if err := decoder.Decode(&expectedDecoded); err != nil {
					t.Fatal(err)
				}
				value["decoded"] = expectedDecoded
			}
			expected[item.Key] = value
		}
		encoded, _ := json.Marshal(captured)
		var actual map[string]any
		decoder = json.NewDecoder(bytes.NewReader(encoded))
		decoder.UseNumber()
		if err := decoder.Decode(&actual); err != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatalf("%s: full capture receipt differs: %s; want %v (%v)", test.Name, encoded, expected, err)
		}
		if test.NoPersist {
			entries, err := os.ReadDir(output)
			if err != nil || len(entries) != 0 {
				t.Fatal(test.Name, "failed admission persisted output", err)
			}
		} else {
			receiptData, err := os.ReadFile(filepath.Join(output, profile.CaptureID+".json"))
			var persisted ProbeCaptureReceipt
			if err != nil || json.Unmarshal(receiptData, &persisted) != nil || !reflect.DeepEqual(persisted, captured) {
				t.Fatal(test.Name, "persisted receipt differs")
			}
		}
		if test.Status == "CAPTURED" {
			if test.Ordinary {
				ordinaryCaptureBase, _ = json.Marshal(captured)
			} else if frameCaptureBase == nil {
				frameCaptureBase, _ = json.Marshal(captured)
			}
			published, err := os.ReadFile(filepath.Join(output, profile.CaptureID+".png"))
			snapshot, sourceErr := os.ReadFile(filepath.Join(snapshots, "new.png"))
			if err != nil || sourceErr != nil || !bytes.Equal(published, originalPNG) || !bytes.Equal(snapshot, originalPNG) {
				t.Fatal(test.Name, "original PNG identity or preservation differs")
			}
			if test.Ordinary || test.Fault == "capture_positive_extra_types" {
				// Frame-only consumption is separate; the positive producer historically
				// ignored ordinary-only fields while report timestamps remain strict.
				continue
			}
			for _, linkCase := range captureFixture.LinkCases {
				var evidence map[string]any
				if err := json.Unmarshal(evidenceFixture.Bundle, &evidence); err != nil {
					t.Fatal(err)
				}
				selected := captured
				imageHex := captureFixture.ImageHex
				switch linkCase.Mutate {
				case "unknown":
					selected.Status, selected.Reason = "UNKNOWN", "capture unavailable"
					selected.MemoryAfter = nil
					imageHex = ""
				case "session":
					selected.Session = "wrong"
				case "image":
					imageHex = "00"
				case "empty_decoded", "empty_observations", "evidence_hash", "live_guard":
					before, after := *selected.MemoryBefore, *selected.MemoryAfter
					selected.MemoryBefore, selected.MemoryAfter = &before, &after
					switch linkCase.Mutate {
					case "empty_decoded":
						before.Decoded, after.Decoded = nil, nil
					case "empty_observations":
						before.Observations, after.Observations = nil, nil
					case "evidence_hash":
						before.SessionEvidenceSHA256, after.SessionEvidenceSHA256 = strings.Repeat("b", 64), strings.Repeat("b", 64)
					case "live_guard":
						selected.Provenance, before.Provenance, after.Provenance = "live", "live", "live"
						before.ProcessGuarded, after.ProcessGuarded = false, false
					}
				}
				evidence["captures"] = []ProbeCaptureObservation{{Receipt: selected, ImageHex: imageHex}}
				input, err := json.Marshal(evidence)
				if err != nil {
					t.Fatal(err)
				}
				linked, linkErr := reportProbeEvidence(input)
				if linkCase.Error != "" {
					if linkErr == nil || linkErr.Error() != linkCase.Error {
						t.Fatal(linkCase.Name, "link refusal differs", linkErr)
					}
					continue
				}
				if linkErr != nil || linked.Status != linkCase.Status || len(linked.Captures) != 1 {
					t.Fatal(linkCase.Name, "capture linkage differs", linkErr)
				}
				if linkCase.Status == "UNKNOWN" && len(linked.CoveredAreas) != 0 {
					t.Fatal(linkCase.Name, "unavailable capture counted as coverage")
				}
				// Compose the full expected report from the preexisting literal
				// cohort oracle and the independent capture receipt contract.
				baseBytes, _ := json.Marshal(evidenceFixture.Expected)
				var wanted map[string]any
				if err := json.Unmarshal(baseBytes, &wanted); err != nil {
					t.Fatal(err)
				}
				wanted["bundle_sha256"], wanted["events"] = fmt.Sprintf("%x", sha256.Sum256(input)), evidence["events"]
				receiptBytes, _ := json.Marshal(selected)
				link := ProbeCaptureLink{CaptureID: profile.CaptureID, EventID: profile.EventID, Checkpoint: profile.Checkpoint, Status: "ACCEPTED", ReceiptSHA256: fmt.Sprintf("%x", sha256.Sum256(receiptBytes)), Provenance: "synthetic_peer", ImagePath: profile.CaptureID + ".png", ImageSHA256: fmt.Sprintf("%x", sha256.Sum256(originalPNG))}
				if linkCase.Status == "UNKNOWN" {
					wanted["status"], wanted["covered_areas"] = "UNKNOWN", []uint32{}
					wanted["checkpoints"].([]any)[0].(map[string]any)["status"] = "UNKNOWN"
					wanted["checkpoints"].([]any)[0].(map[string]any)["reason"] = "capture evidence unavailable"
					link.Status, link.Reason, link.ImagePath, link.ImageSHA256 = "UNKNOWN", "capture unavailable", "", ""
				}
				wanted["captures"] = []ProbeCaptureLink{link}
				wantedBytes, _ := json.Marshal(wanted)
				actualBytes, _ := json.Marshal(linked)
				var normalizedWanted, normalizedActual any
				if json.Unmarshal(wantedBytes, &normalizedWanted) != nil || json.Unmarshal(actualBytes, &normalizedActual) != nil || !reflect.DeepEqual(normalizedWanted, normalizedActual) {
					t.Fatal(linkCase.Name, "full linked report differs")
				}
			}
		} else {
			if _, err := os.Lstat(filepath.Join(output, profile.CaptureID+".png")); !os.IsNotExist(err) {
				t.Fatal(test.Name, "unaccepted image was published")
			}
		}
		if test.Fault == "capture_partial_timeout" {
			partial, err := os.ReadFile(filepath.Join(snapshots, "new.png"))
			if err != nil || !bytes.Equal(partial, originalPNG[:8]) {
				t.Fatal(test.Name, "failed partial was removed or changed")
			}
		}
	}
	// Independent Pillow RGB conversion and resize/mean facts are saved data.
	// Reuse a previously qualified capture, without any additional acquisition.
	if len(frameCaptureBase) == 0 {
		t.Fatal("frame cases lack an existing qualified capture")
	}
	frameZipData, err := os.ReadFile("testdata/probe-frame-normalization.zip")
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(frameZipData)) != "5fc1cc91c1056c7f035642a07321b5cec1b6618d1b921de03a9c670b247126fc" {
		t.Fatal("frame oracle ZIP", err)
	}
	frameZip, err := zip.NewReader(bytes.NewReader(frameZipData), int64(len(frameZipData)))
	if err != nil || len(frameZip.File) != 14 {
		t.Fatal("frame oracle members", err)
	}
	indexFile, err := frameZip.Open("index.json")
	if err != nil {
		t.Fatal(err)
	}
	frameIndex, err := io.ReadAll(indexFile)
	_ = indexFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	var frameOracle struct {
		Comparisons []struct {
			ID              string
			CurrentID       string `json:"current_id"`
			PreviousID      string `json:"previous_id"`
			SumAbsRGB       uint64 `json:"sum_abs_rgb"`
			MeanFloat64Bits string `json:"mean_float64_bits"`
		}
	}
	var frameSources []struct {
		ID                      string
		PNGFile                 string `json:"png_file"`
		PNGSHA256               string `json:"png_sha256"`
		ConvertedRGB3SHA256     string `json:"converted_rgb3_sha256"`
		Normalized640RGB3SHA256 string `json:"normalized640_rgb3_sha256"`
		Sample64RGB3SHA256      string `json:"sample64_rgb3_sha256"`
		Width, Height           int
	}
	var sourceIndex struct{ Sources json.RawMessage }
	if json.Unmarshal(frameIndex, &frameOracle) != nil || json.Unmarshal(frameIndex, &sourceIndex) != nil || json.Unmarshal(sourceIndex.Sources, &frameSources) != nil || len(frameSources) != 13 || len(frameOracle.Comparisons) != 12 {
		t.Fatal("frame oracle index")
	}
	framePNGs := map[string][]byte{}
	frameSourceIndices := map[string]int{}
	for i, source := range frameSources {
		file, err := frameZip.Open(source.PNGFile)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(file)
		_ = file.Close()
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != source.PNGSHA256 {
			t.Fatal(source.ID, "frame PNG pin", err)
		}
		framePNGs[source.ID], frameSourceIndices[source.ID] = data, i
	}
	var baseFrameReceipt ProbeCaptureReceipt
	if err := json.Unmarshal(frameCaptureBase, &baseFrameReceipt); err != nil {
		t.Fatal(err)
	}
	var frameBaseBundle ProbeEvidenceBundle
	if err := json.Unmarshal(evidenceFixture.Bundle, &frameBaseBundle); err != nil {
		t.Fatal(err)
	}
	// Match the existing evidence fixture's canonical admission serialization,
	// preserving integer literals while retaining the capture's original hash.
	var frameAdmissionDocument any
	frameAdmissionDecoder := json.NewDecoder(bytes.NewReader(frameBaseBundle.Admission))
	frameAdmissionDecoder.UseNumber()
	if err := frameAdmissionDecoder.Decode(&frameAdmissionDocument); err != nil {
		t.Fatal(err)
	}
	frameBaseBundle.Admission, _ = json.Marshal(frameAdmissionDocument)
	if baseFrameReceipt.MemoryBefore.SessionEvidenceSHA256 != fmt.Sprintf("%x", sha256.Sum256(frameBaseBundle.Admission)) {
		t.Fatal("saved frame admission fixture does not match captured evidence hash")
	}
	frameStageChecks, framePairChecks := 0, 0
	for _, source := range frameSources {
		bundle := frameBaseBundle
		receipt := baseFrameReceipt
		receipt.CaptureID = "frame-first-" + source.ID
		receipt.ImagePath = receipt.CaptureID + ".png"
		receipt.ImageSHA256, receipt.ImageBytes, receipt.Width, receipt.Height = source.PNGSHA256, int64(len(framePNGs[source.ID])), source.Width, source.Height
		bundle.Captures = []ProbeCaptureObservation{{Receipt: receipt, ImageHex: hex.EncodeToString(framePNGs[source.ID])}}
		bundle.FrameComparisons = []ProbeFrameComparison{{CaptureID: receipt.CaptureID}}
		raw, _ := json.Marshal(bundle)
		before := bytes.Clone(raw)
		got, err := reportProbeEvidence(raw)
		if err != nil || len(got.FrameComparisons) != 1 || !bytes.Equal(raw, before) {
			t.Fatal(source.ID, "first frame analysis", err)
		}
		facts := got.FrameComparisons[0]
		if facts.Status != "AVAILABLE" || facts.SourceRGBSHA256 != source.ConvertedRGB3SHA256 || facts.NormalizedRGBSHA256 != source.Normalized640RGB3SHA256 || facts.ComparisonRGBSHA256 != source.Sample64RGB3SHA256 || facts.MeanRGBDifference == nil || *facts.MeanRGBDifference != 999 || facts.SumAbsRGB != nil {
			t.Fatalf("%s independent RGB stages/first999 differ: %+v", source.ID, facts)
		}
		bundle.FrameComparisons = nil
		noRequest, _ := json.Marshal(bundle)
		plain, err := reportProbeEvidence(noRequest)
		got.FrameComparisons = nil
		got.BundleSHA256 = plain.BundleSHA256
		plainJSON, _ := json.Marshal(plain)
		compatibleJSON, _ := json.Marshal(got)
		if err != nil || plain.FrameComparisons != nil || !reflect.DeepEqual(got, plain) || !bytes.Equal(plainJSON, compatibleJSON) || bytes.Contains(plainJSON, []byte("frame_comparisons")) {
			t.Fatal(source.ID, "omitted frame analysis changed existing report", err)
		}
		frameStageChecks += 3
	}
	for _, pair := range frameOracle.Comparisons {
		bundle := frameBaseBundle
		pairSources := []string{pair.CurrentID}
		if pair.PreviousID != "" {
			pairSources = append([]string{pair.PreviousID}, pairSources...)
		}
		for i, id := range pairSources {
			source := frameSources[frameSourceIndices[id]]
			receipt := baseFrameReceipt
			receipt.CaptureID = fmt.Sprintf("frame-%s-%d", pair.ID, i)
			receipt.ImagePath = receipt.CaptureID + ".png"
			receipt.ImageSHA256, receipt.ImageBytes, receipt.Width, receipt.Height = source.PNGSHA256, int64(len(framePNGs[id])), source.Width, source.Height
			bundle.Captures = append(bundle.Captures, ProbeCaptureObservation{Receipt: receipt, ImageHex: hex.EncodeToString(framePNGs[id])})
		}
		bundle.FrameComparisons = []ProbeFrameComparison{{CaptureID: bundle.Captures[len(bundle.Captures)-1].Receipt.CaptureID}}
		if pair.PreviousID != "" {
			bundle.FrameComparisons[0].PreviousCaptureID = bundle.Captures[0].Receipt.CaptureID
		}
		raw, _ := json.Marshal(bundle)
		got, err := reportProbeEvidence(raw)
		if err != nil || len(got.FrameComparisons) != 1 {
			t.Fatal(pair.ID, "frame pair", err)
		}
		facts := got.FrameComparisons[0]
		bits, err := strconv.ParseUint(pair.MeanFloat64Bits, 16, 64)
		if err != nil || facts.Status != "AVAILABLE" || facts.MeanRGBDifference == nil || math.Float64bits(*facts.MeanRGBDifference) != bits {
			t.Fatalf("%s independent mean differs: %+v", pair.ID, facts)
		}
		if pair.PreviousID == "" {
			if facts.SumAbsRGB != nil || *facts.MeanRGBDifference != 999 {
				t.Fatal(pair.ID, "missing predecessor fabricated sum")
			}
		} else {
			if facts.SumAbsRGB == nil || *facts.SumAbsRGB != pair.SumAbsRGB || facts.PreviousComparisonRGBSHA256 != frameSources[frameSourceIndices[pair.PreviousID]].Sample64RGB3SHA256 {
				t.Fatal(pair.ID, "independent sum/predecessor differs")
			}
			if bundle.Captures[0].Receipt.CaptureID == bundle.Captures[1].Receipt.CaptureID {
				t.Fatal("same source image is not same capture")
			}
		}
		framePairChecks++
	}
	if frameStageChecks != 39 || framePairChecks != 12 {
		t.Fatal("independent frame oracle coverage", frameStageChecks, framePairChecks)
	}
	// Multiple current captures may share one explicitly selected predecessor.
	multi := frameBaseBundle
	for i, id := range []string{"uniform-0", "uniform-3", "uniform-6"} {
		source := frameSources[frameSourceIndices[id]]
		receipt := baseFrameReceipt
		receipt.CaptureID = fmt.Sprintf("frame-shared-%d", i)
		receipt.ImagePath = receipt.CaptureID + ".png"
		receipt.ImageSHA256, receipt.ImageBytes, receipt.Width, receipt.Height = source.PNGSHA256, int64(len(framePNGs[id])), source.Width, source.Height
		multi.Captures = append(multi.Captures, ProbeCaptureObservation{Receipt: receipt, ImageHex: hex.EncodeToString(framePNGs[id])})
	}
	multi.FrameComparisons = []ProbeFrameComparison{{CaptureID: "frame-shared-0"}, {CaptureID: "frame-shared-1", PreviousCaptureID: "frame-shared-0"}, {CaptureID: "frame-shared-2", PreviousCaptureID: "frame-shared-0"}}
	multiRaw, _ := json.Marshal(multi)
	multiReport, err := reportProbeEvidence(multiRaw)
	if err != nil || len(multiReport.FrameComparisons) != 3 || *multiReport.FrameComparisons[0].MeanRGBDifference != 999 || *multiReport.FrameComparisons[1].MeanRGBDifference != 1 || *multiReport.FrameComparisons[2].MeanRGBDifference != 2 {
		t.Fatal("multiple frame pairs/shared predecessor", err)
	}
	for _, fault := range []string{"absent-current", "absent-previous", "self", "forward", "duplicate-current", "too-many", "current-unavailable", "previous-unavailable", "first-current-unavailable", "gray16", "palette", "intermediate-budget", "cross-pid", "cross-session", "cross-epoch", "cross-epoch-restarted", "cross-build", "cross-provenance"} {
		encoded, _ := json.Marshal(multi)
		var bundle ProbeEvidenceBundle
		if err := json.Unmarshal(encoded, &bundle); err != nil {
			t.Fatal(err)
		}
		bundle.FrameComparisons = []ProbeFrameComparison{{CaptureID: "frame-shared-1", PreviousCaptureID: "frame-shared-0"}}
		expectedError := true
		switch fault {
		case "absent-current":
			bundle.FrameComparisons[0].CaptureID = "absent"
		case "absent-previous":
			bundle.FrameComparisons[0].PreviousCaptureID = "absent"
		case "self":
			bundle.FrameComparisons[0].PreviousCaptureID = "frame-shared-1"
		case "forward":
			bundle.FrameComparisons[0].CaptureID = "frame-shared-0"
			bundle.FrameComparisons[0].PreviousCaptureID = "frame-shared-1"
		case "duplicate-current":
			bundle.FrameComparisons = append(bundle.FrameComparisons, bundle.FrameComparisons[0])
		case "too-many":
			bundle.FrameComparisons = make([]ProbeFrameComparison, 257)
		case "cross-pid":
			bundle.Captures[1].Receipt.PID++
		case "cross-session":
			bundle.Captures[1].Receipt.Session = "other"
		case "cross-epoch":
			bundle.Captures[1].Receipt.Epoch++
		case "cross-epoch-restarted":
			// A Linux PID is never reused across epochs, even with a new start
			// time; only a Windows owner may show that.
			bundle.Captures[1].Receipt.Epoch++
			bundle.Captures[1].Receipt.Starttime++
		case "cross-build":
			bundle.Captures[1].Receipt.BuildSHA256 = strings.Repeat("f", 64)
		case "cross-provenance":
			bundle.Captures[1].Receipt.Provenance = "other"
		case "current-unavailable", "previous-unavailable", "first-current-unavailable":
			expectedError = false
			if fault == "first-current-unavailable" {
				bundle.FrameComparisons[0].PreviousCaptureID = ""
			}
			at := 1
			if fault == "previous-unavailable" {
				at = 0
			}
			bundle.Captures[at].Receipt.Status, bundle.Captures[at].Receipt.Reason = "UNKNOWN", "source unavailable"
		case "gray16", "palette", "intermediate-budget":
			expectedError = false
			var raster image.Image = image.NewGray16(image.Rect(0, 0, 1, 1))
			if fault == "palette" {
				raster = image.NewPaletted(image.Rect(0, 0, 1, 1), color.Palette{color.Black, color.White})
			}
			if fault == "intermediate-budget" {
				raster = image.NewNRGBA(image.Rect(0, 0, 50, 4096))
			}
			var buffer bytes.Buffer
			if err := png.Encode(&buffer, raster); err != nil {
				t.Fatal(err)
			}
			data := buffer.Bytes()
			bundle.Captures[1].ImageHex = hex.EncodeToString(data)
			bundle.Captures[1].Receipt.ImageBytes = int64(len(data))
			bundle.Captures[1].Receipt.ImageSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
			bundle.Captures[1].Receipt.Width, bundle.Captures[1].Receipt.Height = raster.Bounds().Dx(), raster.Bounds().Dy()
		}
		raw, _ := json.Marshal(bundle)
		got, err := reportProbeEvidence(raw)
		if (err != nil) != expectedError {
			t.Fatal(fault, "frame structural/availability result", err)
		}
		if expectedError {
			continue
		}
		if len(got.FrameComparisons) != 1 || got.FrameComparisons[0].Status != "UNKNOWN" || got.FrameComparisons[0].MeanRGBDifference != nil || got.FrameComparisons[0].SumAbsRGB != nil {
			t.Fatal(fault, "unavailable analysis fabricated numerical facts")
		}
		bundle.FrameComparisons = nil
		raw, _ = json.Marshal(bundle)
		plain, err := reportProbeEvidence(raw)
		got.FrameComparisons = nil
		got.BundleSHA256 = plain.BundleSHA256
		if err != nil || !reflect.DeepEqual(got, plain) {
			t.Fatal(fault, "frame unavailability changed raw capture/report", err)
		}
		if fault == "gray16" || fault == "palette" || fault == "intermediate-budget" {
			if plain.Captures[1].Status != "ACCEPTED" {
				t.Fatal(fault, "rawaccepted image suppressed")
			}
		}
	}

	// A valid saved-Go warm/cold pair must pass raw linkage before the new
	// comparison identity guard can be tested independently of old refusals.
	pairedData, err := os.ReadFile("testdata/probe-paired.json")
	if err != nil {
		t.Fatal(err)
	}
	var paired struct {
		Report struct{ Events []ProbeEvidenceEvent } `json:"full_normalized_report"`
	}
	if json.Unmarshal(pairedData, &paired) != nil || len(paired.Report.Events) != 10 || len(frameGoAdmission) == 0 {
		t.Fatal("saved Go cross-epoch source scaffold")
	}
	cross := frameBaseBundle
	cross.SourceSchema = "probe-evidence-go-v1"
	cross.Cohort = "go-checkpoint-only-v1"
	cross.Members = nil
	cross.Checks = nil
	cross.Captures = nil
	cross.Events = nil
	var sourceOffset int64
	for _, saved := range paired.Report.Events {
		var event map[string]json.RawMessage
		if json.Unmarshal(saved.Data, &event) != nil {
			t.Fatal("paired source event")
		}
		event["time"] = json.RawMessage(`"2026-11-16T00:00:00+0000"`)
		data, _ := json.Marshal(event)
		cross.Events = append(cross.Events, ProbeEvidenceEvent{Offset: sourceOffset, Data: data})
		sourceOffset += int64(len(data))
	}
	var actionFacts struct {
		Actions map[string]struct{ Effects []string }
	}
	if json.Unmarshal(probeLifecycleActions, &actionFacts) != nil {
		t.Fatal("saved Go operation facts")
	}
	// These are the exact previously published vectors, independent of the new
	// recipe's saved-reader table. Identical receipt bytes must never authorize
	// live acquisition through the saved-only compatibility boundary.
	for _, row := range []struct {
		name, operation string
		effects         []string
	}{
		{"pre-held-acquisition-v1/newgame", "newgame", []string{"qualify-newgame", "select-newgame", "front-end", "boot-handoff", "wait-board"}},
		{"pre-held-acquisition-v1/scenario", "scenario", []string{"acquire-board", "status-running", "toggle-pause", "status-paused", "takeover-control", "toggle-pause", "status-running", "verify-human", "select-data", "select-save", "card-save", "capture-save", "report-save"}},
		{"pre-held-acquisition-v1/prepare-scenario", "prepare-scenario", []string{"acquire-board", "status-running", "toggle-pause", "status-paused", "takeover-control", "toggle-pause", "status-running", "verify-human", "emit-preparation-start", "select-data", "select-save", "card-save", "capture-preparation-save"}},
		{"held-acquisition-v2/scenario", "scenario", []string{"wait-board", "status-running", "toggle-pause", "status-paused", "handoff-human", "toggle-pause", "status-running", "wait-board", "status-running", "toggle-pause", "status-paused", "acquire-board", "takeover-control", "toggle-pause", "status-running", "verify-human", "select-data", "select-save", "card-save", "capture-save", "report-save"}},
		{"held-acquisition-v2-stripped/scenario", "scenario", []string{"wait-board", "status-running", "toggle-pause", "status-paused", "acquire-board", "takeover-control", "toggle-pause", "status-running", "verify-human", "select-data", "select-save", "card-save", "capture-save", "report-save"}},
	} {
		operation, effects := row.name, row.effects
		var historical ProbeRecordBundle
		if json.Unmarshal(frameGoAdmission, &historical) != nil {
			t.Fatal("historical admission scaffold")
		}
		// dupe:allow lifecycle request phase literal
		request := ProbeLifecycleRequest{Session: historical.GoOwner.Profile.Session, Phase: "requested", Nonce: "2-" + row.operation, Operation: row.operation}
		historical.GoOwner.Profile.Requests = []ProbeLifecycleRequest{request}
		historical.GoOwner.Step.Request, historical.GoOwner.Step.Effects = request, effects
		raw, _ := json.Marshal(historical)
		before := bytes.Clone(raw)
		if report, err := admitProbeRecords(raw, probeRecordsSaved); err != nil || report.BundleSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
			t.Fatal("exact historical saved admission", operation, err)
		}
		if _, err := admitProbeRecords(raw, probeRecordsCurrent); err == nil || !strings.Contains(err.Error(), "nonce/operation/linkage") {
			t.Fatal("historical effects admitted as live", operation, err)
		}
		if _, err := readProbeUI(ProbeUIPlan{Admission: raw}, ProbeMemoryRuntime{}); err == nil || !strings.Contains(err.Error(), "nonce/operation/linkage") {
			t.Fatal("historical live UI reached acquisition", operation, err)
		}
		if _, err := admitProbeRecords(raw, 0); err == nil || !strings.Contains(err.Error(), "consumer purpose") {
			t.Fatal("unknown consumer admitted", operation, err)
		}
		if !bytes.Equal(raw, before) {
			t.Fatal("historical record bytes changed")
		}
		// No evidence follows a forced end.
		historical.GoOwner.Step.ForcedEndUnknown = []string{"PCSX2.ini", probePlaytimeFile}
		forced, _ := json.Marshal(historical)
		historical.GoOwner.Step.ForcedEndUnknown = nil
		if _, err := admitProbeRecords(forced, probeRecordsSaved); err == nil || !strings.Contains(err.Error(), "follows a forced end") {
			t.Fatal("forced-end owner step admitted", operation, err)
		}
		// The old newgame vector minus its final wait is the exact current
		// vector, so use a shorter prefix that matches neither closed version.
		for _, changed := range [][]string{effects[:len(effects)-2], append(slices.Clone(effects), "status-running")} {
			historical.GoOwner.Step.Effects = changed
			mutated, _ := json.Marshal(historical)
			if _, err := admitProbeRecords(mutated, probeRecordsSaved); err == nil {
				t.Fatal("saved vector prefix/superset admitted", operation)
			}
		}
	}
	for epoch, operation := range []string{"warm-load", "cold-load"} {
		var records ProbeRecordBundle
		if json.Unmarshal(frameGoAdmission, &records) != nil {
			t.Fatal("saved Go admission scaffold")
		}
		owned := *records.GoOwner.Step.Owned
		owned.PID, owned.Starttime, owned.Epoch = 421+epoch, uint64(123+epoch), &epoch
		request := ProbeLifecycleRequest{Session: records.GoOwner.Profile.Session, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", 3+epoch*2, operation), Operation: operation}
		records.GoOwner.Profile.Requests = []ProbeLifecycleRequest{request}
		records.GoOwner.Step.Request, records.GoOwner.Step.Effects, records.GoOwner.Step.Epoch, records.GoOwner.Step.Owned = request, actionFacts.Actions[operation].Effects, epoch, &owned
		records.GoOwner.Step.Startup.Path = filepath.Join(records.RunRoot, fmt.Sprintf("startup-epoch-%d.json", epoch))
		records.GoOwner.Step.Launcher.PID, records.GoOwner.Step.Launcher.Starttime = 321+epoch, uint64(100+epoch)
		records.AfterProcess = &owned
		for i, record := range records.Records {
			if record.Role == "owned" {
				records.Records[i].Data, _ = json.Marshal(owned)
			}
		}
		admission, _ := json.Marshal(records)
		if _, err := admitProbeRecords(admission, probeRecordsCurrent); err != nil {
			t.Fatal("saved Go epoch admission", epoch, err)
		}
		var receipt ProbeCaptureReceipt
		if json.Unmarshal(frameCaptureBase, &receipt) != nil {
			t.Fatal("capture scaffold")
		}
		receipt.CaptureID = fmt.Sprintf("frame-epoch-%d", epoch)
		receipt.EventID = 3 + epoch*3
		receipt.Checkpoint = 1
		receipt.RunID, receipt.Session, receipt.Epoch, receipt.PID, receipt.Starttime = owned.Session, owned.Session, epoch, owned.PID, owned.Starttime
		receipt.ISOSHA256, receipt.BuildSHA256 = owned.ISOSHA256, records.GoOwner.Profile.Program.SHA256
		for _, memory := range []*ProbeMemoryReport{receipt.MemoryBefore, receipt.MemoryAfter} {
			memory.Session, memory.Epoch, memory.ISOSHA256, memory.BuildSHA256 = receipt.Session, epoch, receipt.ISOSHA256, receipt.BuildSHA256
			memory.SessionEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(admission))
		}
		selected := cross.Events[receipt.EventID-1]
		receipt.LogHex, receipt.LogSHA256, receipt.LogOffset = hex.EncodeToString(selected.Data), fmt.Sprintf("%x", sha256.Sum256(selected.Data)), selected.Offset
		imageData := framePNGs["uniform-0"]
		receipt.ImagePath, receipt.ImageBytes, receipt.ImageSHA256, receipt.Width, receipt.Height = receipt.CaptureID+".png", int64(len(imageData)), fmt.Sprintf("%x", sha256.Sum256(imageData)), 1, 1
		cross.Captures = append(cross.Captures, ProbeCaptureObservation{Receipt: receipt, ImageHex: hex.EncodeToString(imageData), Admission: admission})
		cross.Admission, cross.RunID, cross.Session, cross.ISOSHA256, cross.Epoch = admission, owned.Session, owned.Session, owned.ISOSHA256, &epoch
	}
	crossRaw, _ := json.Marshal(cross)
	crossBaseline, err := reportProbeEvidence(crossRaw)
	if err != nil || len(crossBaseline.Captures) != 2 || crossBaseline.Captures[0].Status != "ACCEPTED" || crossBaseline.Captures[1].Status != "ACCEPTED" {
		t.Fatal("valid raw cross-epoch baseline", err)
	}
	// Direct S0 bundles (initial -> newgame -> scenario) emit save-complete with
	// no tutorial-preparation-start; accept both "initial" and "newgame" owners,
	// while still rejecting unrelated operations.
	for _, tc := range []struct {
		operation string
		wantErr   bool
	}{
		{"initial", false},
		{"newgame", false},
		{"warm-load", true},
	} {
		var direct ProbeEvidenceBundle
		_ = json.Unmarshal(crossRaw, &direct)
		saveCapture := direct.Captures[0]
		var records ProbeRecordBundle
		if json.Unmarshal(saveCapture.Admission, &records) != nil {
			t.Fatal("direct save-complete admission scaffold")
		}
		// dupe:allow lifecycle request phase literal
		request := ProbeLifecycleRequest{Session: records.GoOwner.Profile.Session, Phase: "requested", Nonce: "1-" + tc.operation, Operation: tc.operation}
		records.GoOwner.Profile.Requests = []ProbeLifecycleRequest{request}
		records.GoOwner.Step.Request, records.GoOwner.Step.Effects = request, actionFacts.Actions[tc.operation].Effects
		facts := records.GoOwner.Profile
		facts.Requests = nil
		factsRaw, _ := json.Marshal(facts)
		records.GoOwner.Step.ProfileSHA256 = fmt.Sprintf("%x", sha256.Sum256(factsRaw))
		saveCapture.Admission, _ = json.Marshal(records)
		saveCapture.Receipt.CaptureID, saveCapture.Receipt.EventID = "direct-save-"+tc.operation, 1
		saveCapture.Receipt.ImagePath = saveCapture.Receipt.CaptureID + ".png"
		selected := direct.Events[0]
		saveCapture.Receipt.LogHex, saveCapture.Receipt.LogSHA256, saveCapture.Receipt.LogOffset = hex.EncodeToString(selected.Data), fmt.Sprintf("%x", sha256.Sum256(selected.Data)), selected.Offset
		before, after := *saveCapture.Receipt.MemoryBefore, *saveCapture.Receipt.MemoryAfter
		saveCapture.Receipt.MemoryBefore, saveCapture.Receipt.MemoryAfter = &before, &after
		for _, memory := range []*ProbeMemoryReport{saveCapture.Receipt.MemoryBefore, saveCapture.Receipt.MemoryAfter} {
			memory.SessionEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(saveCapture.Admission))
		}
		direct.Captures = append([]ProbeCaptureObservation{saveCapture}, direct.Captures...)
		directRaw, _ := json.Marshal(direct)
		_, gotErr := reportProbeEvidence(directRaw)
		if tc.wantErr && (gotErr == nil || !strings.Contains(gotErr.Error(), "checkpoint capture lacks its completed source owner operation")) {
			t.Fatalf("save-complete owner %s: got %v, want owner error", tc.operation, gotErr)
		}
		if !tc.wantErr && gotErr != nil {
			t.Fatalf("save-complete owner %s without preparation rejected: %v", tc.operation, gotErr)
		}
	}
	// Saved consumer scaffold only: retain the independent paired events and
	// image facts, then bind a synthetic overwrite/terminal to their Go lineage.
	var story ProbeEvidenceBundle
	if json.Unmarshal(crossRaw, &story) != nil {
		t.Fatal("saved story lacks its paired scaffold")
	}
	story.Cohort = "go-story-checkpoints-v1"
	story.Story = &ProbeStoryFacts{Recipe: "new-game-overwrite", Phase: "complete", TerminalEventID: 12}
	captureTemplates := story.Captures
	story.Captures = nil
	for _, id := range []int{1, 3, 4, 6, 7, 8, 9, 12} {
		index := 0
		if id >= 6 {
			index = 1
		}
		capture := captureTemplates[index]
		capture.Receipt.CaptureID, capture.Receipt.EventID = fmt.Sprintf("saved-story-%d", id), id
		capture.Receipt.ImagePath = capture.Receipt.CaptureID + ".png"
		story.Captures = append(story.Captures, capture)
	}
	for index := range story.Captures {
		capture := &story.Captures[index]
		var records ProbeRecordBundle
		if json.Unmarshal(capture.Admission, &records) != nil {
			t.Fatal("saved story capture admission")
		}
		records.GoOwner.Profile.Scenario = &ProbeScenarioSpec{ID: "first-save-nondefault", Recipe: "new-game-overwrite"}
		operation := ""
		switch capture.Receipt.EventID {
		case 1:
			operation = "newgame"
		case 3, 4:
			operation = "warm-load"
		case 6, 7:
			operation = "cold-load"
		case 8, 9:
			operation = "load"
		case 12:
			operation = "restore"
		}
		request := ProbeLifecycleRequest{Session: records.GoOwner.Profile.Session, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", capture.Receipt.EventID, operation), Operation: operation}
		records.GoOwner.Profile.Requests = []ProbeLifecycleRequest{request}
		records.GoOwner.Step.Request, records.GoOwner.Step.Effects = request, actionFacts.Actions[operation].Effects
		facts := records.GoOwner.Profile
		facts.Requests = nil
		factsRaw, _ := json.Marshal(facts)
		records.GoOwner.Step.ProfileSHA256 = fmt.Sprintf("%x", sha256.Sum256(factsRaw))
		capture.Admission, _ = json.Marshal(records)
		before, after := *capture.Receipt.MemoryBefore, *capture.Receipt.MemoryAfter
		capture.Receipt.MemoryBefore, capture.Receipt.MemoryAfter = &before, &after
		for _, memory := range []*ProbeMemoryReport{capture.Receipt.MemoryBefore, capture.Receipt.MemoryAfter} {
			memory.SessionEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(capture.Admission))
		}
		story.Admission = bytes.Clone(capture.Admission)
	}
	var lastEvent map[string]any
	if json.Unmarshal(story.Events[len(story.Events)-1].Data, &lastEvent) != nil {
		t.Fatal("saved story terminal source")
	}
	for index := range story.Events {
		var event map[string]any
		_ = json.Unmarshal(story.Events[index].Data, &event)
		event["slot"] = 0
		story.Events[index].Data, _ = json.Marshal(event)
	}
	witness := map[string]any{"event": "overwrite-confirmed", "event_id": 11, "checkpoint": 1, "time": "2026-11-16T00:00:00+0000", "slot": 0, "prompt": map[string]any{"index": 2, "Flags": 1, "text": "OverwriteFile1"}, "prompt_headers": map[string]uint64{"mode": 0x2e0, "mc_dialog": 1, "yesno": 0, "message_widget": 2}}
	witnessRaw, _ := json.Marshal(witness)
	story.Events = append(story.Events, ProbeEvidenceEvent{Data: witnessRaw})
	lastEvent["event"], lastEvent["event_id"], lastEvent["slot"] = "story-target-reached", 12, 0
	lastEvent["state"].(map[string]any)["story"] = 50
	terminalRaw, _ := json.Marshal(lastEvent)
	story.Events = append(story.Events, ProbeEvidenceEvent{Data: terminalRaw})
	storyRaw, _ := json.Marshal(story)
	for _, row := range []struct {
		Name, Source, Fault, Status, Error string
		Header, Selection                  uint64
	}{
		{Name: "historical header-only Yes", Status: "PASS"},
		{Name: "historical header-only No", Header: 1, Status: "UNKNOWN"},
		{Name: "current header fallback", Source: "header", Status: "PASS"},
		{Name: "visible No beats raw Yes", Source: "visible_widget", Selection: 1, Status: "UNKNOWN"},
		{Name: "visible Yes beats raw No", Source: "visible_widget", Header: 1, Status: "PASS"},
		{Name: "choice overlaps prompt widget", Source: "visible_widget", Fault: "same-index", Error: "prompt YesNo visible widget observation differs"},
		{Name: "hidden widget", Source: "visible_widget", Fault: "hidden", Error: "prompt YesNo visible widget observation differs"},
		{Name: "unsupported widget", Source: "visible_widget", Fault: "unsupported", Error: "prompt YesNo visible widget observation differs"},
		{Name: "invalid widget selection", Source: "visible_widget", Fault: "invalid", Error: "prompt YesNo visible widget observation differs"},
		{Name: "missing widget selection", Source: "visible_widget", Fault: "missing-selection", Error: "prompt YesNo visible widget observation differs"},
		{Name: "missing effective selection", Source: "visible_widget", Fault: "missing-effective", Error: "prompt YesNo observation lacks its effective selection"},
		{Name: "effective source disagreement", Source: "visible_widget", Fault: "different-effective", Error: "prompt YesNo visible widget observation differs"},
		{Name: "unknown source", Source: "unknown", Error: "unknown prompt YesNo observation source"},
		{Name: "header disagreement", Source: "header", Header: 1, Error: "prompt YesNo header observation differs"},
	} {
		var candidate ProbeEvidenceBundle
		_ = json.Unmarshal(storyRaw, &candidate)
		var event map[string]any
		_ = json.Unmarshal(candidate.Events[10].Data, &event)
		event["prompt_headers"].(map[string]any)["yesno"] = row.Header
		if row.Source != "" {
			choice := map[string]any{"source": row.Source, "selection": row.Selection}
			if row.Source == "visible_widget" {
				widget := map[string]any{"index": 3, "Flags": 1, "text": "YesNo", "selection": row.Selection}
				switch row.Fault {
				case "same-index":
					widget["index"] = 2
				case "hidden":
					widget["Flags"] = 3
				case "unsupported":
					widget["unsupported"] = true
				case "invalid":
					widget["selection"] = 2
				case "missing-selection":
					delete(widget, "selection")
				case "missing-effective":
					delete(choice, "selection")
				case "different-effective":
					choice["selection"] = 1
				}
				choice["widget"] = widget
			}
			event["prompt_yesno"] = choice
		}
		candidate.Events[10].Data, _ = json.Marshal(event)
		var offset int64
		for index := range candidate.Events {
			event := &candidate.Events[index]
			event.Offset = offset
			offset += int64(len(event.Data))
			var identity struct {
				EventID int `json:"event_id"`
			}
			_ = json.Unmarshal(event.Data, &identity)
			for captureIndex := range candidate.Captures {
				receipt := &candidate.Captures[captureIndex].Receipt
				if receipt.EventID == identity.EventID {
					receipt.LogOffset, receipt.LogHex, receipt.LogSHA256 = event.Offset, hex.EncodeToString(event.Data), fmt.Sprintf("%x", sha256.Sum256(event.Data))
				}
			}
		}
		input, _ := json.Marshal(candidate)
		before := bytes.Clone(input)
		outcome, err := reportProbeEvidence(input)
		if !bytes.Equal(input, before) || row.Error != "" && (err == nil || err.Error() != row.Error) || row.Error == "" && (err != nil || outcome.Status != row.Status) {
			t.Fatalf("%s saved YesNo evidence: %s %v", row.Name, outcome.Status, err)
		}
	}
	cross.FrameComparisons = []ProbeFrameComparison{{CaptureID: "frame-epoch-1", PreviousCaptureID: "frame-epoch-0"}}
	crossRaw, _ = json.Marshal(cross)
	if _, err := reportProbeEvidence(crossRaw); err == nil || err.Error() != "frame comparison crosses actual process/session/epoch identity" {
		t.Fatal("exact new cross-epoch comparison guard", err)
	}
	// Actual ordinary acquisition above uses the synthetic legacy memory peer.
	// Reuse the independent saved-Go admission scaffold for consumer-only cases;
	// this is not another acquisition or a claim of native Go runtime lineage.
	if len(ordinaryCaptureBase) == 0 {
		t.Fatal("ordinary consumer lacks controlled acquisition scaffold")
	}
	var ordinaryRecords ProbeRecordBundle
	if json.Unmarshal(frameGoAdmission, &ordinaryRecords) != nil || ordinaryRecords.GoOwner == nil || ordinaryRecords.GoOwner.Step.Owned == nil {
		t.Fatal("ordinary saved-Go admission scaffold")
	}
	ordinaryOwned := ordinaryRecords.GoOwner.Step.Owned
	ordinaryBase := frameBaseBundle
	ordinaryBase.SourceSchema, ordinaryBase.Cohort, ordinaryBase.Admission = "probe-evidence-go-v1", "go-frame-only-v1", bytes.Clone(frameGoAdmission)
	ordinaryBase.RunID, ordinaryBase.Session, ordinaryBase.ISOSHA256, ordinaryBase.Epoch = ordinaryOwned.Session, ordinaryOwned.Session, ordinaryOwned.ISOSHA256, ordinaryOwned.Epoch
	ordinaryBase.Members, ordinaryBase.Checks, ordinaryBase.Story, ordinaryBase.Resume = nil, nil, nil, nil
	ordinaryBase.Events, ordinaryBase.Captures, ordinaryBase.FrameComparisons = nil, nil, nil
	ordinaryOffset := int64(81920)
	for i, sourceID := range []string{"uniform-0", "uniform-3"} {
		var receipt ProbeCaptureReceipt
		if json.Unmarshal(ordinaryCaptureBase, &receipt) != nil {
			t.Fatal("ordinary controlled receipt")
		}
		receipt.CaptureID, receipt.EventID, receipt.Checkpoint = fmt.Sprintf("ordinary-%d", i), 11+i*26, 0
		receipt.RunID, receipt.Session, receipt.Epoch, receipt.PID, receipt.Starttime = ordinaryBase.RunID, ordinaryBase.Session, *ordinaryBase.Epoch, ordinaryOwned.PID, ordinaryOwned.Starttime
		receipt.ISOSHA256, receipt.BuildSHA256 = ordinaryBase.ISOSHA256, ordinaryRecords.GoOwner.Profile.Program.SHA256
		for _, memory := range []*ProbeMemoryReport{receipt.MemoryBefore, receipt.MemoryAfter} {
			memory.Session, memory.Epoch, memory.ISOSHA256, memory.BuildSHA256 = receipt.Session, receipt.Epoch, receipt.ISOSHA256, receipt.BuildSHA256
			memory.SessionEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(ordinaryBase.Admission))
		}
		log, _ := json.Marshal(map[string]any{"event": "go-frame-capture", "event_id": receipt.EventID, "checkpoint": 0, "capture_id": receipt.CaptureID, "time": "2026-11-16T00:00:00+0000"})
		log = append(log, '\n')
		receipt.LogHex, receipt.LogSHA256, receipt.LogOffset = hex.EncodeToString(log), fmt.Sprintf("%x", sha256.Sum256(log)), ordinaryOffset
		source := frameSources[frameSourceIndices[sourceID]]
		receipt.ImagePath, receipt.ImageSHA256, receipt.ImageBytes, receipt.Width, receipt.Height = receipt.CaptureID+".png", source.PNGSHA256, int64(len(framePNGs[sourceID])), source.Width, source.Height
		ordinaryBase.Events = append(ordinaryBase.Events, ProbeEvidenceEvent{Offset: ordinaryOffset, Data: log})
		ordinaryBase.Captures = append(ordinaryBase.Captures, ProbeCaptureObservation{Receipt: receipt, ImageHex: hex.EncodeToString(framePNGs[sourceID])})
		ordinaryOffset += int64(len(log)) + 113 // Selected slices preserve real gaps, not array-index IDs/offsets.
	}
	ordinaryBase.FrameComparisons = []ProbeFrameComparison{{CaptureID: "ordinary-0"}, {CaptureID: "ordinary-1", PreviousCaptureID: "ordinary-0"}}
	ordinaryRaw, _ := json.Marshal(ordinaryBase)
	ordinaryBefore := bytes.Clone(ordinaryRaw)
	ordinaryReport, err := reportProbeEvidence(ordinaryRaw)
	if err != nil || !bytes.Equal(ordinaryRaw, ordinaryBefore) || ordinaryReport.Status != "PASS" || ordinaryReport.LiveOwnership || len(ordinaryReport.Checkpoints) != 0 || len(ordinaryReport.CoveredAreas) != 0 || len(ordinaryReport.Rows) != 0 || len(ordinaryReport.Captures) != 2 || len(ordinaryReport.FrameComparisons) != 2 || len(ordinaryReport.Events) != 2 || !strings.Contains(ordinaryReport.Limits, "PASS means one-to-one accepted event/receipt membership, not checkpoint, native or retention coverage") {
		t.Fatal("gapped ordinary saved report", err)
	}
	for i, event := range ordinaryReport.Events {
		if event.Offset != ordinaryBase.Events[i].Offset || !bytes.Equal(bytes.TrimSpace(event.Data), bytes.TrimSpace(ordinaryBase.Events[i].Data)) {
			t.Fatal("ordinary report changed selected source IDs/offsets/time/body")
		}
	}
	for _, capture := range ordinaryReport.Captures {
		if capture.Status != "ACCEPTED" || capture.Checkpoint != 0 {
			t.Fatal("ordinary raw acceptance differs", capture)
		}
	}
	first, changed := ordinaryReport.FrameComparisons[0], ordinaryReport.FrameComparisons[1]
	if first.Status != "AVAILABLE" || first.MeanRGBDifference == nil || *first.MeanRGBDifference != 999 || first.SumAbsRGB != nil || changed.Status != "AVAILABLE" || changed.MeanRGBDifference == nil || math.Float64bits(*changed.MeanRGBDifference) != 0x3ff0000000000000 || changed.SumAbsRGB == nil || *changed.SumAbsRGB != 9216 {
		t.Fatal("ordinary saved frame arithmetic differs", first, changed)
	}
	// Saved private-transport facts exercise the consumer only. No X server,
	// credential file, key event or native screenshot is created by these rows.
	privateRecordsBytes, _ := json.Marshal(ordinaryRecords)
	var privateRecords ProbeRecordBundle
	_ = json.Unmarshal(privateRecordsBytes, &privateRecords)
	privateRecords.GoOwner.Profile = privateProfile
	privateOwned := *privateRecords.GoOwner.Step.Owned
	privateOwned.PINESlot, privateOwned.PINESocket = 28012, "/tmp/fixture-runtime/pcsx2.sock.28012"
	privateRecords.GoOwner.Step.Owned = &privateOwned
	privateRecords.AfterProcess = &privateOwned
	privateFacts := privateProfile
	privateFacts.Requests = nil
	privateFactsBytes, _ := json.Marshal(privateFacts)
	privateRecords.GoOwner.Step.ProfileSHA256 = fmt.Sprintf("%x", sha256.Sum256(privateFactsBytes))
	for index := range privateRecords.Records {
		if privateRecords.Records[index].Role == "owned" {
			privateRecords.Records[index].Data, _ = json.Marshal(privateOwned)
		}
	}
	privateAdmission, _ := json.Marshal(privateRecords)
	if _, err := admitProbeRecords(privateAdmission, probeRecordsCurrent); err != nil {
		t.Fatal("private saved owner fixture", err)
	}
	for _, fault := range []string{"", "nonce", "target-birth", "target-environment", "window", "server-birth", "authority", "forwarding", "key", "pressed", "missing-pressed", "null-pressed", "legacy-ack", "legacy-source"} {
		var bundle ProbeEvidenceBundle
		_ = json.Unmarshal(ordinaryRaw, &bundle)
		bundle.Admission = privateAdmission
		for index := range bundle.Captures {
			receipt := &bundle.Captures[index].Receipt
			receipt.TriggerBackend, receipt.Provenance = "private-x11", "owned_go"
			receipt.PadSourceSHA256 = fmt.Sprintf("%x", sha256.Sum256(probePadLayout))
			receipt.GuideCommand = "tap GUIDE 0.05 " + receipt.CaptureID
			effect := ProbeX11Effect{CaptureID: receipt.CaptureID, Display: ":89", AuthoritySHA: strings.Repeat("a", 64), Server: privateProfile.PrivateX11.Server, Window: 0x200001, Target: privateOwned, ClientPID: privateOwned.PID, ForwardersOff: true, Keys: []string{"F8"}}
			if index == 0 {
				switch fault {
				case "nonce":
					effect.CaptureID = "other-attempt"
				case "target-birth":
					effect.Target.Starttime++
				case "target-environment":
					effect.Target.EnvironmentSHA256 = strings.Repeat("f", 64)
				case "window":
					effect.Window = 0
				case "server-birth":
					effect.Server.Starttime++
				case "authority":
					effect.AuthoritySHA = strings.Repeat("f", 64)
				case "forwarding":
					effect.ForwardersOff = false
				case "key":
					effect.Keys = []string{"F9"}
				case "pressed":
					effect.Pressed = true
				case "legacy-source":
					receipt.PadSourceSHA256 = "1c1dab832d28026ad960eeb9d08e19c5ab40e00f9c30517aadc906921c555a36"
				}
			}
			receipt.X11Effect = &effect
			ack, _ := json.Marshal(effect)
			if index == 0 && (fault == "missing-pressed" || fault == "null-pressed") {
				var fields map[string]json.RawMessage
				_ = json.Unmarshal(ack, &fields)
				delete(fields, "pressed")
				if fault == "null-pressed" {
					fields["pressed"] = json.RawMessage("null")
				}
				ack, _ = json.Marshal(fields)
			}
			receipt.GuideAckHex = hex.EncodeToString(append(append([]byte("ok "), ack...), '\n'))
			if fault == "legacy-ack" && index == 0 {
				receipt.GuideAckHex = hex.EncodeToString([]byte("ok\n"))
			}
			for _, memory := range []*ProbeMemoryReport{receipt.MemoryBefore, receipt.MemoryAfter} {
				memory.Provenance, memory.ProcessGuarded = "owned_go", true
				memory.SessionEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(privateAdmission))
			}
		}
		raw, _ := json.Marshal(bundle)
		got, err := reportProbeEvidence(raw)
		if (err != nil) != (fault != "") || fault == "" && (got.Status != "PASS" || got.LiveOwnership || len(got.Captures) != 2) {
			t.Fatal("saved private F8 linkage", fault, err)
		}
	}
	for _, fault := range []string{"", "linux-codec", "missing-codec", "foreign-codec", "second-ordinal", "raw-byte", "jpeg-byte", "capture", "epoch", "parent", "tags", "receipt", "normalization", "preserved", "extra-UI", "disabled", "gapped-id", "gapped-offset", "parent-raw", "build", "width-u16", "width-u8", "request", "request-length", "reply", "comparison-history"} {
		var bundle ProbeEvidenceBundle
		_ = json.Unmarshal(ordinaryRaw, &bundle)
		bundle.Captures, bundle.Events = bundle.Captures[:1], bundle.Events[:1]
		bundle.FrameComparisons = []ProbeFrameComparison{{CaptureID: bundle.Captures[0].Receipt.CaptureID}}
		var records ProbeRecordBundle
		_ = json.Unmarshal(bundle.Admission, &records)
		records.GoOwner.Profile.Frames = &ProbeFramePolicy{MaxRunSeconds: 60, MaxRetainedFrames: 4, MaxManagedFiles: 64, MaxManagedBytes: 128 << 20, MaxJournalBytes: 8 << 20, RetainFirstRawWitness: fault != "disabled"}
		if fault == "linux-codec" {
			if !testLinuxJPEG {
				continue
			}
			records.GoOwner.Profile.Frames.JPEGEncoder = &probeLinuxJPEG
		}
		facts := records.GoOwner.Profile
		facts.Requests = nil
		factsBytes, _ := json.Marshal(facts)
		records.GoOwner.Step.ProfileSHA256 = fmt.Sprintf("%x", sha256.Sum256(factsBytes))
		bundle.Admission, _ = json.Marshal(records)
		capture := &bundle.Captures[0]
		oldReceipt := capture.Receipt
		capture.Receipt = ProbeCaptureReceipt{}
		if json.Unmarshal(managedCaptureBase, &capture.Receipt) != nil || len(managedPNGBase) == 0 {
			t.Fatal("witness fixture lacks its actual managed acquisition")
		}
		capture.ImageHex = hex.EncodeToString(managedPNGBase)
		receipt := &capture.Receipt
		receipt.CaptureID, receipt.EventID, receipt.Checkpoint = oldReceipt.CaptureID, oldReceipt.EventID, oldReceipt.Checkpoint
		receipt.RunID, receipt.Session, receipt.Epoch, receipt.PID, receipt.Starttime, receipt.ISOSHA256, receipt.BuildSHA256 = oldReceipt.RunID, oldReceipt.Session, oldReceipt.Epoch, oldReceipt.PID, oldReceipt.Starttime, oldReceipt.ISOSHA256, oldReceipt.BuildSHA256
		receipt.LogHex, receipt.LogSHA256, receipt.LogOffset = oldReceipt.LogHex, oldReceipt.LogSHA256, oldReceipt.LogOffset
		receipt.Provenance = "owned_go"
		if fault == "build" {
			receipt.BuildSHA256 = strings.Repeat("d", 64)
		}
		tags := slices.Clone(receipt.MemoryBefore.Decoded[0].FrameTags)
		if len(tags) != 3 {
			t.Fatal("saved witness scaffold has no source tags")
		}
		for _, memory := range []*ProbeMemoryReport{receipt.MemoryBefore, receipt.MemoryAfter} {
			memory.Provenance, memory.ProcessGuarded = "owned_go", true
			memory.Session, memory.Epoch, memory.ISOSHA256, memory.BuildSHA256 = receipt.Session, receipt.Epoch, receipt.ISOSHA256, receipt.BuildSHA256
			memory.SessionEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(bundle.Admission))
			// Keep the actual managed source's request/reply packets. These are
			// saved-consumer fixtures, with synthetic ownership claims only.
			switch fault {
			case "width-u16":
				tags[0], memory.Observations[0].Value, memory.Decoded[0].FrameTags[0] = 65536, 65536, 65536
			case "width-u8":
				tags[2], memory.Observations[2].Value, memory.Decoded[0].FrameTags[2] = 256, 256, 256
			case "request":
				packet, _ := hex.DecodeString(memory.Observations[0].RequestHex)
				packet[5] ^= 1
				memory.Observations[0].RequestHex = hex.EncodeToString(packet)
			case "request-length":
				// A non-canonical length byte: the replay sends the canonical
				// request, which the reader compares with this one.
				packet, _ := hex.DecodeString(memory.Observations[0].RequestHex)
				packet[0] = 8
				memory.Observations[0].RequestHex = hex.EncodeToString(packet)
			case "reply":
				packet, _ := hex.DecodeString(memory.Observations[2].ReplyHex)
				packet[4] = 1
				memory.Observations[2].ReplyHex = hex.EncodeToString(packet)
			}
		}
		if fault == "parent-raw" {
			data, _ := hex.DecodeString(receipt.LogHex)
			data = append([]byte{' '}, data...)
			receipt.LogHex, receipt.LogSHA256 = hex.EncodeToString(data), fmt.Sprintf("%x", sha256.Sum256(data))
		}
		if fault == "preserved" {
			receipt.SnapshotPreserved = true
		}
		if fault == "extra-UI" {
			receipt.MemoryBefore.Decoded = append(receipt.MemoryBefore.Decoded, ProbeMemoryDecoded{ID: "unrelated-player", Kind: "player", Status: "KNOWN", Player: &ProbeSavedPlayer{}})
			receipt.MemoryAfter.Decoded = slices.Clone(receipt.MemoryBefore.Decoded)
		}
		rawPNG, _ := hex.DecodeString(capture.ImageHex)
		raster, _, err := decodePNG(rawPNG, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		normalized, _, comparison, err := normalizeProbeFrame(raster)
		if err != nil {
			t.Fatal(err)
		}
		comparison.CaptureID = receipt.CaptureID
		var jpegBytes bytes.Buffer
		if err := jpeg.Encode(&jpegBytes, normalized, &jpeg.Options{Quality: 82}); err != nil {
			t.Fatal(err)
		}
		capture.WitnessJPEGHex = hex.EncodeToString(jpegBytes.Bytes())
		canonical, _ := json.Marshal(receipt)
		finished, _ := time.Parse(time.RFC3339Nano, receipt.FinishedAt)
		selected := map[string]any{"event": "go-frame-retained", "event_id": receipt.EventID + 1, "parent_event_id": receipt.EventID, "capture_id": receipt.CaptureID, "checkpoint": 0, "epoch": receipt.Epoch, "session": receipt.Session, "time": finished.Add(time.Second).Format(time.RFC3339Nano), "t": 1, "jpeg": "f0001.jpg", "jpeg_sha256": fmt.Sprintf("%x", sha256.Sum256(jpegBytes.Bytes())), "jpeg_quality": 82, "codec_qualification": "go-image-jpeg-unqualified", "source_png": "f0001.source.png", "source_png_sha256": receipt.ImageSHA256, "source_png_bytes": receipt.ImageBytes, "source_receipt": "f0001.source.json", "source_receipt_sha256": fmt.Sprintf("%x", sha256.Sum256(canonical)), "source_receipt_bytes": len(canonical), "mode": tags[0], "story": tags[1], "week": tags[2] + 1, "comparison": comparison}
		switch fault {
		case "linux-codec":
			encoded, label, err := probeLinuxJPEG.encode(normalized, 82)
			if err != nil {
				t.Fatal(err)
			}
			capture.WitnessJPEGHex = hex.EncodeToString(encoded)
			selected["codec_qualification"], selected["jpeg_sha256"] = label, fmt.Sprintf("%x", sha256.Sum256(encoded))
		case "foreign-codec":
			selected["codec_qualification"] = probeLinuxJPEG.Preset
		case "missing-codec":
			delete(selected, "codec_qualification")
		case "second-ordinal":
			selected["jpeg"] = "f0002.jpg"
		case "raw-byte":
			rawPNG[len(rawPNG)-1] ^= 1
			capture.ImageHex = hex.EncodeToString(rawPNG)
		case "jpeg-byte":
			changed := bytes.Clone(jpegBytes.Bytes())
			changed[len(changed)-1] ^= 1
			capture.WitnessJPEGHex = hex.EncodeToString(changed)
			selected["jpeg_sha256"] = fmt.Sprintf("%x", sha256.Sum256(changed))
		case "capture":
			selected["capture_id"] = "other-attempt"
		case "epoch":
			selected["epoch"] = receipt.Epoch + 1
		case "parent":
			selected["parent_event_id"] = receipt.EventID + 1
		case "tags":
			selected["week"] = tags[2] + 2
		case "receipt":
			selected["source_receipt_sha256"] = strings.Repeat("f", 64)
		case "normalization":
			comparison.NormalizedRGBSHA256 = strings.Repeat("f", 64)
			selected["comparison"] = comparison
		case "gapped-id":
			selected["event_id"] = receipt.EventID + 2
		case "comparison-history":
			mean, sum := float64(999), uint64(123)
			comparison.PreviousCaptureID, comparison.MeanRGBDifference, comparison.SumAbsRGB = "fabricated-predecessor", &mean, &sum
			selected["comparison"] = comparison
		}
		selectedBytes, _ := json.Marshal(selected)
		logBytes, _ := hex.DecodeString(receipt.LogHex)
		capture.WitnessEvent = &ProbeEvidenceEvent{Offset: receipt.LogOffset + int64(len(logBytes)), Data: selectedBytes}
		if fault == "gapped-offset" {
			capture.WitnessEvent.Offset += 11
		}
		raw, _ := json.Marshal(bundle)
		got, err := reportProbeEvidence(raw)
		if (err != nil) != (fault != "" && fault != "linux-codec") || (fault == "" || fault == "linux-codec") && (got.Status != "PASS" || got.LiveOwnership || len(got.Checkpoints) != 0 || len(got.Captures) != 1 || got.Captures[0].ImagePath != "f0001.source.png") {
			t.Fatal("saved same ordinary PNG/Q82 witness", fault, err)
		}
	}
	for _, fault := range []string{"unknown", "refused", "empty-events", "empty-captures", "missing-event", "missing-receipt", "extra-event", "duplicate-event", "duplicate-event-capture", "duplicate-receipt", "duplicate-receipt-event", "missing-checkpoint", "null-checkpoint", "positive-checkpoint", "wrong-kind", "wrong-capture-id", "bad-time", "missing-cohort", "empty-cohort", "checkpoint-cohort", "story-cohort", "non-Go", "members", "checks", "story", "resume"} {
		var bundle ProbeEvidenceBundle
		if json.Unmarshal(ordinaryRaw, &bundle) != nil {
			t.Fatal("ordinary saved report clone")
		}
		if fault != "unknown" && fault != "refused" {
			bundle.FrameComparisons = nil // Target ordinary structural guards, not missing frame-request references.
		}
		var event map[string]json.RawMessage
		if json.Unmarshal(bundle.Events[1].Data, &event) != nil {
			t.Fatal("ordinary selected source event")
		}
		switch fault {
		case "unknown", "refused":
			bundle.Captures[1].Receipt.Status, bundle.Captures[1].Receipt.Reason = strings.ToUpper(fault), "ordinary acquisition unavailable"
			bundle.Captures[1].Receipt.MemoryAfter, bundle.Captures[1].ImageHex = nil, ""
		case "empty-events":
			bundle.Events = nil
		case "empty-captures":
			bundle.Captures = nil
		case "missing-event":
			bundle.Captures[1].Receipt.EventID = 99
		case "missing-receipt":
			bundle.Captures = bundle.Captures[:1]
		case "extra-event":
			bundle.Events = append(bundle.Events, ProbeEvidenceEvent{Offset: ordinaryOffset + 101, Data: json.RawMessage(`{"event":"go-frame-capture","event_id":99,"checkpoint":0,"capture_id":"ordinary-unmatched","time":"2026-11-16T00:00:00+0000"}`)})
		case "duplicate-event":
			event["event_id"] = json.RawMessage(`11`)
		case "duplicate-event-capture":
			event["capture_id"] = json.RawMessage(`"ordinary-0"`)
		case "duplicate-receipt":
			bundle.Captures[1].Receipt.CaptureID = "ordinary-0"
		case "duplicate-receipt-event":
			bundle.Captures[1].Receipt.EventID = 11
		case "missing-checkpoint":
			delete(event, "checkpoint")
		case "null-checkpoint":
			event["checkpoint"] = json.RawMessage(`null`)
		case "positive-checkpoint":
			event["checkpoint"] = json.RawMessage(`1`)
			bundle.Captures[1].Receipt.Checkpoint = 1
		case "wrong-kind":
			event["event"] = json.RawMessage(`"health"`)
		case "wrong-capture-id":
			event["capture_id"] = json.RawMessage(`"ordinary-wrong"`)
		case "bad-time":
			event["time"] = json.RawMessage(`"not-a-timestamp"`)
		case "empty-cohort":
			bundle.Cohort = ""
		case "checkpoint-cohort":
			bundle.Cohort = "go-checkpoint-only-v1"
		case "story-cohort":
			bundle.Cohort = "go-story-checkpoints-v1"
		case "non-Go":
			bundle.SourceSchema, bundle.Admission = frameBaseBundle.SourceSchema, bytes.Clone(frameBaseBundle.Admission)
			bundle.RunID, bundle.Session, bundle.ISOSHA256, bundle.Epoch = frameBaseBundle.RunID, frameBaseBundle.Session, frameBaseBundle.ISOSHA256, frameBaseBundle.Epoch
			var legacy ProbeCaptureReceipt
			if json.Unmarshal(ordinaryCaptureBase, &legacy) != nil {
				t.Fatal("ordinary legacy admission source")
			}
			for i := range bundle.Captures {
				receipt := &bundle.Captures[i].Receipt
				receipt.RunID, receipt.Session, receipt.Epoch, receipt.PID, receipt.Starttime, receipt.ISOSHA256, receipt.BuildSHA256 = legacy.RunID, legacy.Session, legacy.Epoch, legacy.PID, legacy.Starttime, legacy.ISOSHA256, legacy.BuildSHA256
				for _, memory := range []*ProbeMemoryReport{receipt.MemoryBefore, receipt.MemoryAfter} {
					memory.Session, memory.Epoch, memory.ISOSHA256, memory.BuildSHA256 = legacy.Session, legacy.Epoch, legacy.ISOSHA256, legacy.BuildSHA256
					memory.SessionEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(bundle.Admission))
				}
			}
		case "members":
			bundle.Members = []string{"ordinary-is-not-a-comparison"}
		case "checks":
			bundle.Checks = []ProbeEvidenceCheck{{ID: "ordinary-is-not-a-comparison"}}
		case "story":
			bundle.Story = &ProbeStoryFacts{}
		case "resume":
			bundle.Resume = &ProbeResumeFacts{}
		}
		if slices.Contains([]string{"duplicate-event", "duplicate-event-capture", "missing-checkpoint", "null-checkpoint", "positive-checkpoint", "wrong-kind", "wrong-capture-id", "bad-time"}, fault) {
			log, _ := json.Marshal(event)
			log = append(log, '\n')
			bundle.Events[1].Data = log
			bundle.Captures[1].Receipt.LogHex, bundle.Captures[1].Receipt.LogSHA256 = hex.EncodeToString(log), fmt.Sprintf("%x", sha256.Sum256(log))
		}
		input, _ := json.Marshal(bundle)
		if fault == "missing-cohort" {
			var document map[string]json.RawMessage
			if json.Unmarshal(input, &document) != nil {
				t.Fatal("ordinary missing-cohort wire fixture")
			}
			delete(document, "cohort")
			input, _ = json.Marshal(document)
		}
		before := bytes.Clone(input)
		got, err := reportProbeEvidence(input)
		if !bytes.Equal(input, before) {
			t.Fatal(fault, "ordinary report mutated source bytes")
		}
		if fault != "unknown" && fault != "refused" {
			if err == nil {
				t.Fatal(fault, "malformed ordinary saved report was accepted")
			}
			continue
		}
		if err != nil || got.Status != "UNKNOWN" || len(got.Captures) != 2 || got.Captures[1].Status != "UNKNOWN" || got.Captures[1].Reason != "ordinary acquisition unavailable" || len(got.Checkpoints) != 0 || len(got.CoveredAreas) != 0 || len(got.FrameComparisons) != 2 || got.FrameComparisons[1].Status != "UNKNOWN" || got.FrameComparisons[1].MeanRGBDifference != nil || got.FrameComparisons[1].SumAbsRGB != nil {
			t.Fatal(fault, "unavailable ordinary capture produced coverage/arithmetic or lost its source outcome", err)
		}
	}
	oldZero := frameBaseBundle
	oldZero.Captures, oldZero.FrameComparisons = nil, nil
	oldZero.Events = slices.Clone(frameBaseBundle.Events)
	for i, saved := range oldZero.Events {
		var event map[string]json.RawMessage
		if json.Unmarshal(saved.Data, &event) != nil {
			t.Fatal("legacy zero-checkpoint source")
		}
		event["checkpoint"] = json.RawMessage(`0`)
		oldZero.Events[i].Data, _ = json.Marshal(event)
	}
	oldZeroRaw, _ := json.Marshal(oldZero)
	oldZeroReport, err := reportProbeEvidence(oldZeroRaw)
	if err != nil || oldZeroReport.Status != "UNKNOWN" || len(oldZeroReport.Checkpoints) != 0 {
		t.Fatal("ordinary scope changed preexisting zero-checkpoint outcome", err)
	}
}

// writeSyntheticPeerFiles parses the owned process record from admission and
// writes the matching synthetic records.json and proc/<pid> files under root.
func writeSyntheticPeerFiles(t *testing.T, root string, admission []byte, stopped, staleBefore bool) (ProbeProcessRecord, string, string) {
	t.Helper()
	var records ProbeRecordBundle
	if err := json.Unmarshal(admission, &records); err != nil {
		t.Fatal(err)
	}
	var owned ProbeProcessRecord
	for _, record := range records.Records {
		if record.Role == "owned" {
			if err := json.Unmarshal(record.Data, &owned); err != nil {
				t.Fatal(err)
			}
		}
	}
	processRoot := filepath.Join(root, "proc", strconv.Itoa(owned.PID))
	// dupe:allow private directory mode used by every fixture root
	if err := os.MkdirAll(processRoot, 0700); err != nil {
		t.Fatal(err)
	}
	// dupe:allow 18 placeholder fields in synthetic Linux /proc/<pid>/stat
	statText := fmt.Sprintf("%d (probe peer) S %s%d 0\n", owned.PID, strings.Repeat("0 ", 18), owned.Starttime)
	if stopped {
		statText = strings.Replace(statText, ") S ", ") T ", 1)
	}
	if staleBefore {
		statText = strings.Replace(statText, fmt.Sprintf("%d 0\n", owned.Starttime), fmt.Sprintf("%d 0\n", owned.Starttime+1), 1)
	}
	for path, data := range map[string][]byte{
		filepath.Join(root, "records.json"):   admission,
		filepath.Join(processRoot, "stat"):    []byte(statText),
		filepath.Join(processRoot, "cmdline"): []byte(strings.Join(owned.Cmdline, "\x00") + "\x00"),
		filepath.Join(processRoot, "exe"):     []byte("synthetic-executable-v1"),
	} {
		// dupe:allow private file mode used by every fixture file
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return owned, processRoot, statText
}

// TestProbeSamplerTagDriftCleanup exercises sampleProbeFrame with a real
// ProbeFrameRun and ProbeArtifactBudget across consecutive managed tag-drift
// captures, verifying snaps/ stays empty, capture_errors increments on every
// attempt, state.NativeSlot returns to nil, and neither MaxSnapshotFiles (256)
// nor the artifact budget is exhausted.
func TestProbeSamplerTagDriftCleanup(t *testing.T) {
	memoryData, err := os.ReadFile("testdata/probe-memory.json")
	if err != nil {
		t.Fatal(err)
	}
	var memoryFixture struct{ Bundle json.RawMessage }
	if err := json.Unmarshal(memoryData, &memoryFixture); err != nil {
		t.Fatal(err)
	}
	captureData, err := os.ReadFile("testdata/probe-capture.json")
	if err != nil {
		t.Fatal(err)
	}
	var captureFixture struct {
		ImageHex string `json:"image_hex"`
	}
	if err := json.Unmarshal(captureData, &captureFixture); err != nil {
		t.Fatal(err)
	}
	capturePNG, err := hex.DecodeString(captureFixture.ImageHex)
	if err != nil {
		t.Fatal(err)
	}

	projectRoot := t.TempDir()
	// dupe:allow matches synthetic legacy admission data root
	root := filepath.Join(projectRoot, "generated", "run")
	snapshots := filepath.Join(root, "profile", "PCSX2", "snaps")
	output := filepath.Join(root, "captures")
	for _, dir := range []string{root, filepath.Dir(snapshots), snapshots, output} {
		// dupe:allow private directory mode used by every fixture root
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		// dupe:allow private directory mode used by every fixture root
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}

	var plan ProbeMemoryBundle
	if err := json.Unmarshal(memoryFixture.Bundle, &plan); err != nil {
		t.Fatal(err)
	}
	var compactAdmission bytes.Buffer
	if err := json.Compact(&compactAdmission, []byte(strings.ReplaceAll(string(plan.Admission), "/probe-project", projectRoot))); err != nil {
		t.Fatal(err)
	}
	admissionRaw := compactAdmission.Bytes()
	replies := slices.Clone(plan.Replies[:3])
	_, processRoot, _ := writeSyntheticPeerFiles(t, root, admissionRaw, false, false)

	padSocket := filepath.Join(root, probeRootSockets[0])
	peerSocket := filepath.Join(root, probeRootSockets[1])
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: peerSocket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	padListener, err := net.ListenUnix("unix", &net.UnixAddr{Name: padSocket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer padListener.Close()

	const drifts = 260
	peerErr := make(chan error, 1)
	go func() {
		defer close(peerErr)
		for round := 0; round < 2*drifts; round++ {
			conn, err := listener.AcceptUnix()
			if err != nil {
				peerErr <- err
				return
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			for index := 0; index < 3; index++ {
				packet := make([]byte, 9)
				if _, err := io.ReadFull(conn, packet); err != nil {
					_ = conn.Close()
					peerErr <- err
					return
				}
				reply, err := hex.DecodeString(replies[index])
				if err != nil {
					_ = conn.Close()
					peerErr <- err
					return
				}
				if round%2 == 1 && index == 0 {
					binary.LittleEndian.PutUint16(reply[5:], binary.LittleEndian.Uint16(reply[5:])+1)
				}
				if _, err := conn.Write(reply); err != nil {
					_ = conn.Close()
					peerErr <- err
					return
				}
			}
			_ = conn.Close()
			if round%2 == 0 {
				pad, err := padListener.AcceptUnix()
				if err != nil {
					peerErr <- err
					return
				}
				command := make([]byte, len("tap GUIDE 0.05"))
				_, err = io.ReadFull(pad, command)
				if err == nil {
					_, err = io.WriteString(pad, "ok")
				}
				_ = pad.Close()
				if err != nil {
					peerErr <- err
					return
				}
				// dupe:allow private file mode used by every fixture file
				if err := os.WriteFile(filepath.Join(snapshots, fmt.Sprintf("drift-%d.png", round/2)), capturePNG, 0600); err != nil {
					peerErr <- err
					return
				}
			}
		}
		peerErr <- nil
	}()

	rootInfo, err := os.Lstat(root)
	if err != nil {
		t.Fatal(err)
	}
	snapInfo, err := os.Lstat(snapshots)
	if err != nil {
		t.Fatal(err)
	}
	padInfo, err := os.Lstat(padSocket)
	if err != nil {
		t.Fatal(err)
	}
	peerInfo, err := os.Lstat(peerSocket)
	if err != nil {
		t.Fatal(err)
	}
	const mibShift = 20 // dupe:allow 20, MiB bit shift matching ProbeArtifactBudget caps
	budget := &ProbeArtifactBudget{
		MaxFiles: 16,
		MaxBytes: 64 << mibShift,
		Roots:    map[string]os.FileInfo{root: rootInfo},
		NativeFiles: map[string]os.FileInfo{
			padSocket:  padInfo,
			peerSocket: peerInfo,
		},
		SnapshotRoots: map[string]os.FileInfo{snapshots: snapInfo},
		RunRoot:       root,
		ProfileTree:   filepath.Join(root, "profile"),
		AuditPeriod:   time.Hour,
		Baseline: map[string]bool{
			filepath.Join(root, "records.json"):   true,
			filepath.Join(root, "capture.lock"):   true,
			filepath.Join(processRoot, "stat"):    true,
			filepath.Join(processRoot, "cmdline"): true,
			filepath.Join(processRoot, "exe"):     true,
		},
	}
	journal := &ProbeEventJournal{MaxBytes: 16 << mibShift, Budget: budget}
	defer journal.log.close()
	now := time.Now()
	state := &ProbeFrameRun{
		// dupe:allow one-hour synthetic run limit so the drift loop never hits cutoff
		Policy:       ProbeFramePolicy{MaxRunSeconds: 3600, MaxRetainedFrames: 16, MaxManagedFiles: 16, MaxManagedBytes: 64 << mibShift, MaxJournalBytes: 16 << mibShift},
		Runtime:      ProbeCaptureRuntime{Memory: ProbeMemoryRuntime{Provenance: "synthetic_peer", Root: root, TimeoutMS: 1000}, Snapshots: snapshots, Output: output, BackendPID: os.Getpid()}, // dupe:allow synthetic peer provenance matching probe_capture.go
		Admission:    admissionRaw,
		Budget:       budget,
		Ready:        true,
		Started:      now,
		EpochStarted: now,
		NextAttempt:  now.Add(-time.Second),
		NextHealth:   now.Add(time.Hour),
		NextStorage:  now.Add(time.Hour),
	}
	profile := ProbeLifecycleProfile{Root: root, Program: RegistryInput{SHA256: plan.BuildSHA256}, Frames: &state.Policy}
	for i := 1; i <= drifts; i++ {
		tick := time.Now()
		state.NextAttempt = tick.Add(-time.Second)
		if err := sampleProbeFrame(profile, journal, state, tick); err != nil {
			t.Fatalf("drift %d failed: %v", i, err)
		}
		if state.NativeSlot != nil {
			t.Fatalf("drift %d leaked native slot: %+v", i, state.NativeSlot)
		}
		if state.Summary.CaptureErrors != uint64(i) || state.Summary.SampleSuccesses != 0 || state.Summary.SelectedCommits != 0 {
			t.Fatalf("drift %d summary mismatch: %+v", i, state.Summary)
		}
		entries, err := os.ReadDir(snapshots)
		if err != nil || len(entries) != 0 {
			t.Fatalf("drift %d left %d snapshot files (err=%v)", i, len(entries), err)
		}
	}
	if err := <-peerErr; err != nil {
		t.Fatalf("mock peer error: %v", err)
	}
}
