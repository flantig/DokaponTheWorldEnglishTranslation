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

	"golang.org/x/sys/unix"
)

// TestProbeFaultNative drives the abnormal-exit fault against a child shell
// standing in for the emulator while the test stands in for the controller:
// every refusal leaves the target running, the exact identity receives one
// SIGKILL, and a zombie or reaped target receives nothing.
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
	native.Session, native.Profile, native.Epoch, native.ISOSHA256 = "fault-test", profileDir, &epoch, strings.Repeat("a", 64)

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
	if err := defaultProbeLifecycleDeadlines(&profile); err != nil {
		t.Fatal(err)
	}

	// The test stands in for the controller: it holds lifecycle.lock, and its
	// receipts show a completed launch of this epoch and a running watch.
	controller, err := os.OpenFile(filepath.Join(root, "lifecycle.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	receipts := filepath.Join(root, "receipts")
	if err := os.Mkdir(receipts, 0700); err != nil {
		t.Fatal(err)
	}
	receiptPath := filepath.Join(root, "startup-epoch-1.json")
	write := func(path string, value any, mode os.FileMode) {
		data, _ := json.Marshal(value)
		_ = os.Remove(path)
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	stage := func(record ProbeProcessRecord, factsSHA string) {
		facts := ProbeStartupFacts{Epoch: 1, Native: record}
		write(receiptPath, facts, 0400)
		data, _ := json.Marshal(facts)
		write(filepath.Join(receipts, "10001-resume.complete.json"), ProbeLifecycleStep{Status: "COMPLETED", Epoch: 1, ProfileSHA256: factsSHA, Startup: &RegistryInput{Path: receiptPath, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}}, 0600)
	}
	watchPending := filepath.Join(receipts, "10002-watch-00-watch-progress.pending.json")
	write(watchPending, ProbeLifecycleEffect{Phase: "pending"}, 0600)

	// alive asks the kernel, as the parent, whether the target has exited,
	// without reaping it.
	alive := func(pid int) bool {
		time.Sleep(50 * time.Millisecond)
		descriptor, err := unix.PidfdOpen(pid, 0)
		if err != nil {
			return false
		}
		defer unix.Close(descriptor)
		var info unix.Siginfo
		return unix.Waitid(unix.P_PIDFD, descriptor, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil) == nil && info.Signo == 0
	}

	for _, row := range []struct {
		name, refusal string
		pin           func(RegistryInput) RegistryInput
		record        func(ProbeProcessRecord) ProbeProcessRecord
		setup         func() func()
		factsSHA      string
		signals       bool
		exited        bool // the target is already gone before this row
	}{
		{name: "profile-pin-differs", refusal: "fault lifecycle profile differs from its pin", pin: func(in RegistryInput) RegistryInput { in.SHA256 = strings.Repeat("0", 64); return in }},
		{name: "controller-absent", refusal: "fault requires a running lifecycle controller", setup: func() func() { return func() {} }},
		{name: "controller-mid-stop", refusal: "newest effect to be watch-progress", setup: func() func() {
			stop := filepath.Join(receipts, "10003-stop-00-terminate.pending.json")
			write(stop, ProbeLifecycleEffect{Phase: "pending"}, 0600)
			return func() { _ = os.Remove(stop) }
		}},
		{name: "later-epoch-exists", refusal: "fault epoch is not the current startup epoch", setup: func() func() {
			later := filepath.Join(root, "startup-epoch-2.json")
			write(later, ProbeStartupFacts{Epoch: 2}, 0400)
			return func() { _ = os.Remove(later) }
		}},
		{name: "receipt-symlink", refusal: "fault startup receipt must be a private regular file", setup: func() func() {
			moved := filepath.Join(t.TempDir(), "startup-epoch-1.json")
			if err := os.Rename(receiptPath, moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, receiptPath); err != nil {
				t.Fatal(err)
			}
			return func() {}
		}},
		{name: "concurrent-fault", refusal: "another fault already holds this startup receipt", setup: func() func() {
			first, err := os.Open(receiptPath)
			if err != nil || syscall.Flock(int(first.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
				t.Fatal(err)
			}
			return func() { _ = first.Close() }
		}},
		{name: "launch-from-other-profile", refusal: "no completed step of this profile names the fault startup receipt", factsSHA: strings.Repeat("3", 64)},
		{name: "epoch-differs", refusal: "fault startup receipt names another epoch", record: func(in ProbeProcessRecord) ProbeProcessRecord {
			other := 0
			in.Epoch = &other
			return in
		}},
		{name: "session-differs", refusal: "fault target belongs to another session", record: func(in ProbeProcessRecord) ProbeProcessRecord { in.Session = "other"; return in }},
		{name: "target-in-another-root", refusal: "fault target argv does not bind the private profile", record: func(in ProbeProcessRecord) ProbeProcessRecord {
			in.Profile = filepath.Join(t.TempDir(), "profile")
			return in
		}},
		{name: "iso-differs", refusal: "fault target build or ISO differs from the profile", record: func(in ProbeProcessRecord) ProbeProcessRecord {
			in.ISOSHA256 = strings.Repeat("1", 64)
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
		// The killed child is not reaped yet: a zombie is an exit, never a target.
		{name: "zombie-target", refusal: "fault target exited before signal; no signal sent", exited: true},
		{name: "repeat-after-reap", refusal: "fault target exited before signal; no signal sent", exited: true, setup: func() func() {
			_ = child.Wait()
			return func() {}
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			record, request := native, ProbeFaultRequest{Version: 1, Profile: pin, Epoch: 1}
			if row.record != nil {
				record = row.record(native)
			}
			if row.pin != nil {
				request.Profile = row.pin(pin)
			}
			factsSHA := probeLifecycleFactsSHA(profile)
			if row.factsSHA != "" {
				factsSHA = row.factsSHA
			}
			stage(record, factsSHA)
			if row.name != "controller-absent" {
				if err := syscall.Flock(int(controller.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
					t.Fatal(err)
				}
				defer syscall.Flock(int(controller.Fd()), syscall.LOCK_UN)
			}
			if row.setup != nil {
				defer row.setup()()
			}
			raw, _ := json.Marshal(request)
			report, err := faultProbeNative(raw)
			if !row.signals {
				if err == nil || !strings.Contains(err.Error(), row.refusal) || report.Signal != "" {
					t.Fatalf("refusal %q: %+v %v", row.refusal, report, err)
				}
				if !row.exited && !alive(native.PID) {
					t.Fatal("refused fault disturbed the target")
				}
				return
			}
			if err != nil || report.Signal != "SIGKILL" || report.ExitConfirmedAt == nil || report.CardSHA256Before != fmt.Sprintf("%x", sha256.Sum256(card)) || report.Native.PID != native.PID {
				t.Fatalf("exact fault: %+v %v", report, err)
			}
			if alive(native.PID) {
				t.Fatal("exact fault left the target running")
			}
		})
	}
	status, ok := child.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("target did not exit by SIGKILL: %v", child.ProcessState)
	}
}
