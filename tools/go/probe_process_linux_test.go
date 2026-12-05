package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
		{name: "watch-already-complete", refusal: "fault requires an unfinished watch-progress effect", setup: func() func() {
			done := filepath.Join(receipts, "10002-watch.complete.json")
			write(done, ProbeLifecycleStep{Status: "UNKNOWN"}, 0600)
			return func() { _ = os.Remove(done) }
		}},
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

// TestProbeStopSignal covers the signal outcomes of the shared owner below the
// fault and STOP callers: a target gone at send reports an exit before the
// signal, a pending signal refuses, and a target that ignores SIGTERM leaves
// a delivered but unconfirmed signal.
func TestProbeStopSignal(t *testing.T) {
	// The residue observer reads /proc processes and Unix sockets. A shell
	// started through a link named bwrap, whose argv names the PCSX2 app id,
	// stands in for a sandbox left behind; the trailing ":" keeps the shell
	// from replacing itself with sleep.
	bwrap := filepath.Join(t.TempDir(), "bwrap")
	if err := os.Symlink("/bin/sh", bwrap); err != nil {
		t.Fatal(err)
	}
	sandbox := exec.Command(bwrap, "-c", "sleep 30; :", probeFlatpakAppID)
	if err := sandbox.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sandbox.Process.Kill(); _ = sandbox.Wait() })
	want := fmt.Sprintf("bwrap process pid %d argv %q", sandbox.Process.Pid, []string{bwrap, "-c", "sleep 30; :", probeFlatpakAppID})
	residue, err := observeProbeNativeResidue()
	if err != nil || !slices.Contains(residue, want) {
		t.Fatalf("native residue %v %v, want %q", residue, err, want)
	}
	// A Windows root is judged here, but never launched.
	if err := refuseProbeNativeOwner(ProbeLifecycleProfile{Windows: &ProbeWindowsLaunch{}}); err != errProbeWindowsLaunch {
		t.Fatal("Linux launch guard admitted the Windows block", err)
	}
	// The cleanup record names a forced end only when there was one.
	for _, forced := range []bool{false, true} {
		root := privateProbeTestRoot(t)
		state := ProbeLifecycleProcesses{Launched: true, NativeExited: true, ForcedEnd: forced}
		_, _ = terminateProbeProcesses(&state, ProbeMemoryRuntime{Root: root}, "", time.Millisecond, nil)
		var facts map[string]any
		data, err := os.ReadFile(filepath.Join(root, "cleanup-epoch-0-1.json"))
		if err != nil || json.Unmarshal(data, &facts) != nil {
			t.Fatal("cleanup record", err)
		}
		if value, present := facts["forced_end"]; present != forced || forced && value != true {
			t.Fatal("forced_end in the cleanup record", forced, facts)
		}
	}
	// A forced end always leaves PCSX2.ini and the playtime row unproven; the
	// card only when it differs from its last stable bytes.
	source, lastSafe, other := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	for _, row := range []struct {
		name, card, lastSafe string
		cardUnknown          bool
	}{
		{"first epoch, source preserved", source, "", false},
		{"first epoch, card changed", other, "", true},
		{"later epoch, postflush preserved", lastSafe, lastSafe, false},
		{"later epoch, source bytes are not the baseline", source, lastSafe, true},
		{"card not flushed", "", lastSafe, true},
	} {
		unknown := probeForcedEndUnknown(row.card, row.lastSafe, source)
		if !slices.Equal(unknown[:2], []string{"PCSX2.ini", probePlaytimeFile}) || slices.Contains(unknown, "card") != row.cardUnknown {
			t.Fatal(row.name, unknown)
		}
	}
	start := func(script string) (*exec.Cmd, ProbeProcessRecord) {
		child := exec.Command("/bin/sh", "-c", script)
		if _, err := child.StdinPipe(); err != nil {
			t.Fatal(err)
		}
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = child.Process.Kill()
			_ = child.Wait()
		})
		for deadline := time.Now().Add(5 * time.Second); ; {
			record, err := observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_launcher"}, child.Process.Pid, nil, "")
			if err == nil && slices.Contains(record.Cmdline, script) {
				return child, record
			}
			if time.Now().After(deadline) {
				t.Fatalf("child never reached its exec image: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	for _, row := range []struct {
		name, script string
		signal       syscall.Signal
		pendingTERM  bool // stop the child and leave a SIGTERM pending first
		reapAtSend   bool // the child exits and is reaped right before the send
		preSendFails bool // the caller's last check refuses right before the send
		exitedBefore bool
		signaled     bool
		refusal      string
		unconfirmed  bool
	}{
		// STOP racing a natural exit: ESRCH at send is an exit before STOP.
		{name: "stop-esrch-at-send", script: "read line", signal: syscall.SIGTERM, reapAtSend: true, exitedBefore: true},
		{name: "fault-esrch-at-send", script: "read line", signal: syscall.SIGKILL, reapAtSend: true, exitedBefore: true},
		// SIGKILL cannot stay pending (it is delivered even to a stopped task), so
		// a pending SIGTERM exercises the same SigPnd/ShdPnd mask reading.
		{name: "fault-pending-signal", script: "read line", signal: syscall.SIGKILL, pendingTERM: true, refusal: "pending SIGKILL or SIGTERM"},
		{name: "fault-presend-refuses", script: "read line", signal: syscall.SIGKILL, preSendFails: true, refusal: "phase changed"},
		{name: "stop-unconfirmed", script: "trap '' TERM; read line", signal: syscall.SIGTERM, signaled: true, unconfirmed: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			child, record := start(row.script)
			if row.pendingTERM {
				// A stopped process keeps SIGTERM pending until it continues.
				if err := child.Process.Signal(syscall.SIGSTOP); err != nil {
					t.Fatal(err)
				}
				time.Sleep(50 * time.Millisecond)
				if err := child.Process.Signal(syscall.SIGTERM); err != nil {
					t.Fatal(err)
				}
			}
			var preSend func() error
			if row.preSendFails {
				preSend = func() error { return errors.New("phase changed") }
			}
			if row.reapAtSend {
				preSend = func() error {
					_ = child.Process.Kill()
					_ = child.Wait()
					return nil
				}
			}
			exitedBefore, signaled, _, err := stopProbeProcess(ProbeMemoryRuntime{}, record, record.ExecutableSHA256, row.signal, time.Now().Add(200*time.Millisecond), preSend)
			switch {
			case exitedBefore != row.exitedBefore || signaled != row.signaled:
				t.Fatalf("exited before %t, signaled %t: %v", exitedBefore, signaled, err)
			case row.refusal != "" && (err == nil || !strings.Contains(err.Error(), row.refusal)):
				t.Fatalf("want refusal %q, got %v", row.refusal, err)
			case row.unconfirmed != errors.Is(err, errProbeExitUnconfirmed):
				t.Fatalf("unconfirmed exit: %v", err)
			case row.refusal == "" && !row.unconfirmed && err != nil:
				t.Fatal(err)
			}
			if row.refusal != "" {
				// Nothing was sent: the child, as its parent sees it, has not exited.
				var status syscall.WaitStatus
				if pid, err := syscall.Wait4(child.Process.Pid, &status, syscall.WNOHANG, nil); err != nil || pid != 0 {
					t.Fatalf("refused signal disturbed the child: %d %v", pid, err)
				}
			}
		})
	}
}

// TestProbePeerKeepsDeadline is the regression for the peer credential
// check: reading SO_PEERCRED through os.File.Fd switched the socket to
// blocking mode, so a later read deadline never fired and a stalled PINE
// peer blocked the read until it closed. After the check, a read on a peer
// that never answers must end with a deadline error within the deadline.
func TestProbePeerKeepsDeadline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peer.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan struct{})
	var release sync.Once
	stall := func() { release.Do(func() { close(accepted) }) }
	go func() {
		peer, err := listener.Accept()
		if err != nil {
			return
		}
		defer peer.Close()
		<-accepted // A stalled emulator: hold the connection, never reply.
	}()
	defer stall()
	connection, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if matches, err := matchesProbeUnixPeer(connection, os.Getpid()); err != nil || !matches {
		t.Fatalf("own peer not matched: %v %v", matches, err)
	}
	started := time.Now()
	_ = connection.SetDeadline(started.Add(200 * time.Millisecond))
	done := make(chan error, 1)
	go func() {
		_, err := connection.Read(make([]byte, 1))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(started) > 2*time.Second {
			t.Fatalf("stalled read ended with %v after %s", err, time.Since(started))
		}
	case <-time.After(5 * time.Second):
		// A blocking-mode read ignores Close, so the peer must hang up first.
		stall()
		<-done
		t.Fatal("the read deadline did not fire after the peer credential check")
	}
}
