package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestProbeFaultNative drives the abnormal-exit fault against a child shell
// standing in for the emulator: every refusal leaves it running, the exact
// identity receives one SIGKILL, and a repeated request sends nothing.
func TestProbeFaultNative(t *testing.T) {
	root := privateProbeTestRoot(t)
	profileDir := filepath.Join(root, "profile")
	if err := os.MkdirAll(filepath.Join(profileDir, "PCSX2", "memcards"), 0700); err != nil {
		t.Fatal(err)
	}
	card := []byte("private working card")
	if err := os.WriteFile(filepath.Join(profileDir, "PCSX2", "memcards", "probe-slot1.ps2"), card, 0600); err != nil {
		t.Fatal(err)
	}

	// A shell blocked on stdin keeps -datapath in its own argv, as pcsx2-qt does.
	argv := []string{"/bin/sh", "-c", "read line", "-datapath", profileDir}
	child := exec.Command(argv[0], argv[1:]...)
	child.Env = []string{"XDG_RUNTIME_DIR=" + t.TempDir()}
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = child.Process.Kill()
		_ = child.Wait()
	})
	var native ProbeProcessRecord
	for deadline := time.Now().Add(5 * time.Second); ; {
		native, err = observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_launcher"}, child.Process.Pid, nil, "")
		if err == nil && slices.Equal(native.Cmdline, argv) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("child never reached its exec image: %+v %v", native, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The namespace form adds the PINE socket and environment the emulator owns.
	native, err = observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_flatpak", PINESlot: 28094}, child.Process.Pid, nil, native.ExecutableSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if native.PINESocket == "" || native.EnvironmentSHA256 == "" {
		t.Fatalf("child namespace identity incomplete: %+v", native)
	}
	epoch := 1
	native.Session, native.Profile, native.Epoch, native.ISOSHA256 = "fault-test", profileDir, &epoch, "synthetic-iso"

	profile := ProbeLifecycleProfile{
		Version: 1, SourceFormat: "go-owned-lifecycle-v1", Root: root, Session: native.Session,
		Flatpak:       &ProbeFlatpakLaunch{RuntimeArgv0: "pcsx2-qt"},
		Program:       RegistryInput{Path: argv[0], SHA256: native.ExecutableSHA256},
		Inputs:        map[string]RegistryInput{"iso": {SHA256: native.ISOSHA256}},
		StopTimeoutMS: 2000,
	}
	profileRaw, _ := json.Marshal(profile)
	profilePath := filepath.Join(t.TempDir(), "lifecycle-profile.json")
	if err := os.WriteFile(profilePath, profileRaw, 0400); err != nil {
		t.Fatal(err)
	}
	pin := RegistryInput{Path: profilePath, Size: int64(len(profileRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(profileRaw))}
	writeReceipt := func(epoch int, record ProbeProcessRecord) string {
		path := filepath.Join(root, fmt.Sprintf("startup-epoch-%d.json", epoch))
		data, _ := json.Marshal(ProbeStartupFacts{Epoch: epoch, Native: record})
		_ = os.Remove(path)
		if err := os.WriteFile(path, data, 0400); err != nil {
			t.Fatal(err)
		}
		return path
	}

	for _, row := range []struct {
		name, refusal string
		pin           func(RegistryInput) RegistryInput
		record        func(ProbeProcessRecord) ProbeProcessRecord
		laterEpoch    bool
		signals       bool
	}{
		{name: "profile-pin-differs", refusal: "fault lifecycle profile differs from its pin", pin: func(in RegistryInput) RegistryInput { in.SHA256 = strings.Repeat("0", 64); return in }},
		{name: "later-epoch-exists", refusal: "fault epoch is not the current startup epoch", laterEpoch: true},
		{name: "session-differs", refusal: "fault target belongs to another session", record: func(in ProbeProcessRecord) ProbeProcessRecord { in.Session = "other"; return in }},
		{name: "argv-unbound-profile", refusal: "fault target argv does not bind the private profile", record: func(in ProbeProcessRecord) ProbeProcessRecord { in.Profile = root; return in }},
		{name: "build-differs", refusal: "fault target build or ISO differs from the profile", record: func(in ProbeProcessRecord) ProbeProcessRecord {
			in.ExecutableSHA256 = strings.Repeat("1", 64)
			return in
		}},
		{name: "reused-birth", refusal: "probe runtime process identity is stale", record: func(in ProbeProcessRecord) ProbeProcessRecord { in.Starttime++; return in }},
		{name: "changed-argv", refusal: "probe runtime process command changed", record: func(in ProbeProcessRecord) ProbeProcessRecord {
			in.Cmdline = append(slices.Clone(in.Cmdline), "extra")
			return in
		}},
		{name: "changed-namespace", refusal: "owned emulator namespace endpoint changed", record: func(in ProbeProcessRecord) ProbeProcessRecord {
			in.EnvironmentSHA256 = strings.Repeat("2", 64)
			return in
		}},
		{name: "exact-native", signals: true},
		{name: "repeat-after-exit", refusal: "fault target had already exited; no signal sent"},
	} {
		t.Run(row.name, func(t *testing.T) {
			record, request := native, ProbeFaultRequest{Version: 1, Profile: pin, Epoch: 1}
			if row.record != nil {
				record = row.record(native)
			}
			if row.pin != nil {
				request.Profile = row.pin(pin)
			}
			writeReceipt(1, record)
			if row.laterEpoch {
				later := writeReceipt(2, record)
				defer os.Remove(later)
			}
			raw, _ := json.Marshal(request)
			report, err := faultProbeNative(raw)
			if !row.signals {
				if err == nil || !strings.Contains(err.Error(), row.refusal) || report.Signal != "" {
					t.Fatalf("refusal %q: %+v %v", row.refusal, report, err)
				}
				if row.name != "repeat-after-exit" {
					if _, alive := observeProbeProcess(ProbeMemoryRuntime{}, native.PID, &native, native.ExecutableSHA256); alive != nil {
						t.Fatalf("refused fault disturbed the target: %v", alive)
					}
				}
				return
			}
			if err != nil || report.Signal != "SIGKILL" || report.ExitConfirmedAt == nil || report.CardSHA256Before != fmt.Sprintf("%x", sha256.Sum256(card)) || report.Native.PID != native.PID {
				t.Fatalf("exact fault: %+v %v", report, err)
			}
			_ = child.Wait()
			status, ok := child.ProcessState.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
				t.Fatalf("target did not exit by SIGKILL: %v", child.ProcessState)
			}
		})
	}
}
