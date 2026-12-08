package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeProbeVirtualPad is a ViGEm system whose machine state the test sets.
type fakeProbeVirtualPad struct {
	version         string
	xinput, added   []int
	joysticks       int
	running         []string
	updates         []probeXUSBReport
	failUpdate      int // the update number (1-based) that fails, 0 for none
	connected, gone bool
	calls           []string
	mu              sync.Mutex // guards updates, read by the test while serving
}

func (f *fakeProbeVirtualPad) busVersion() (string, error) { return f.version, nil }
func (f *fakeProbeVirtualPad) controllers() ([]int, int, error) {
	return slices.Clone(f.xinput), f.joysticks, nil
}
func (f *fakeProbeVirtualPad) processes() ([]string, error) { return f.running, nil }
func (f *fakeProbeVirtualPad) connect() error {
	f.calls, f.connected = append(f.calls, "connect"), true
	return nil
}
func (f *fakeProbeVirtualPad) addX360() (int, error) {
	f.calls = append(f.calls, "add")
	f.xinput = append(f.xinput, f.added...)
	return f.added[0], nil
}
func (f *fakeProbeVirtualPad) update(report probeXUSBReport) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, report)
	if len(f.updates) == f.failUpdate {
		return errors.New("update failed")
	}
	return nil
}
func (f *fakeProbeVirtualPad) updatesSeen() []probeXUSBReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.updates)
}
func (f *fakeProbeVirtualPad) remove() error {
	f.calls, f.xinput = append(f.calls, "remove"), slices.DeleteFunc(f.xinput, func(index int) bool { return slices.Contains(f.added, index) })
	return nil
}
func (f *fakeProbeVirtualPad) disconnect() error {
	f.calls, f.gone = append(f.calls, "disconnect"), true
	return nil
}

// fakeProbePadListener stands in for the Windows registry: it records the
// token each root registered with and hands exchanges to its service.
type fakeProbePadListener struct {
	mu        sync.Mutex
	exchanges map[string]chan probePadExchange
	tokens    map[string]string
}

func (l *fakeProbePadListener) listen(root, token string) (<-chan probePadExchange, func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.exchanges[root] != nil {
		return nil, nil, errors.New("owned pad is already served for this root")
	}
	exchanges := make(chan probePadExchange)
	l.exchanges[root], l.tokens[root] = exchanges, token
	return exchanges, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		delete(l.exchanges, root)
	}, nil
}

func (l *fakeProbePadListener) served(root string) chan probePadExchange {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.exchanges[root]
}

// send passes one framed command to the service of root over two pipes, as
// the Windows dial does, and returns its reply.
func (l *fakeProbePadListener) send(t *testing.T, root, command string) string {
	t.Helper()
	exchanges := l.served(root)
	if exchanges == nil {
		t.Fatal("owned pad unavailable")
	}
	clientCommand, serviceCommand := net.Pipe()
	serviceReply, clientReply := net.Pipe()
	exchanges <- probePadExchange{command: serviceCommand, reply: serviceReply}
	if _, err := io.WriteString(clientCommand, command); err != nil {
		t.Fatal(err)
	}
	clientCommand.Close()
	reply, err := io.ReadAll(clientReply)
	if err != nil {
		t.Fatal(err)
	}
	return string(reply)
}

func TestProbeVirtualPad(t *testing.T) {
	listener := &fakeProbePadListener{exchanges: map[string]chan probePadExchange{}, tokens: map[string]string{}}
	root := privateProbeTestRoot(t)
	system := &fakeProbeVirtualPad{version: probeViGEmBusDriverVersion, added: []int{0}}
	ready, done := make(chan error, 1), make(chan error, 1)
	parent, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	published, removed := ProbeArtifactClaim{ID: "old"}, ProbeArtifactClaim{ID: "old"}
	go serveProbeVirtualPad(context.Background(), ProbePadSpec{Root: root, Backend: probeViGEmBackend, Published: &published, DeviceParent: parent}, system, listener.listen, ready, done, &removed)
	if err := <-ready; err != nil {
		t.Fatal("startup", err)
	}
	device, err := os.Lstat(filepath.Join(root, "pad-device.json"))
	if err != nil || published.Path != filepath.Join(root, "pad-device.json") || !os.SameFile(published.ExpectedInfo, device) || removed != (ProbeArtifactClaim{}) {
		t.Fatal("pad device record or its claim", err, published)
	}
	for _, row := range []struct{ command, reply string }{
		{"tap CROSS+L2 0.01", "ok\n"},
		{"tap CROSS+CROSS 0.01", "err invalid owned pad command\n"},
		{"tap NOPE 0.01", "err invalid owned pad command\n"},
		{"tap START 2", "err invalid owned pad command\n"},
		{"tap GUIDE 0.01 capture-1", "err invalid owned pad command\n"},
		{"releaseall", "ok\n"},
		{"quit", "ok\n"},
	} {
		if reply := listener.send(t, root, row.command); reply != row.reply {
			t.Fatalf("%q replied %q, want %q", row.command, reply, row.reply)
		}
	}
	if err := <-done; err != nil {
		t.Fatal("completion", err)
	}
	want := []probeXUSBReport{{}, {Buttons: 0x1000, LeftTrigger: 255}, {}, {}, {}}
	if !slices.Equal(system.updates, want) {
		t.Fatalf("reports %+v, want %+v", system.updates, want)
	}
	if !slices.Equal(system.calls, []string{"connect", "add", "remove", "disconnect"}) || len(system.xinput) != 0 {
		t.Fatalf("lifecycle calls %v, XInput left %v", system.calls, system.xinput)
	}
	if listener.served(root) != nil || listener.tokens[root] != published.ExpectedSHA256 {
		t.Fatal("stopped pad still reachable")
	}

	// A failed report ends the service with an uncertain effect and still
	// sends neutral, removes the target and disconnects.
	failing := &fakeProbeVirtualPad{version: probeViGEmBusDriverVersion, added: []int{1}, failUpdate: 2}
	failRoot := privateProbeTestRoot(t)
	go serveProbeVirtualPad(context.Background(), ProbePadSpec{Root: failRoot, Backend: probeViGEmBackend}, failing, listener.listen, ready, done, nil)
	if err := <-ready; err != nil {
		t.Fatal("startup", err)
	}
	if reply := listener.send(t, failRoot, "tap START 0.01"); reply != "err input effect uncertain\n" {
		t.Fatalf("failed report replied %q", reply)
	}
	if err := <-done; err == nil || !failing.gone || failing.updates[len(failing.updates)-1] != (probeXUSBReport{}) {
		t.Fatalf("failed report cleanup: %v, %+v", err, failing)
	}

	// A layout button without an X360 mapping refuses before any driver call.
	originalLayout := probePadLayout
	probePadLayout = bytes.Replace(originalLayout, []byte(`"SDL-0/Guide"`), []byte(`"SDL-0/Misc1"`), 1)
	unmapped := &fakeProbeVirtualPad{version: probeViGEmBusDriverVersion, added: []int{0}}
	serveProbeVirtualPad(context.Background(), ProbePadSpec{Root: privateProbeTestRoot(t), Backend: probeViGEmBackend}, unmapped, listener.listen, ready, done, nil)
	probePadLayout = originalLayout
	if err, _ := <-ready, <-done; err == nil || !strings.Contains(err.Error(), "has no X360 mapping") || len(unmapped.calls) != 0 {
		t.Fatal("unmapped layout button", err, unmapped.calls)
	}

	// A tap cut short by cancellation is not acknowledged as done, and the
	// service still ends neutral with the target removed.
	interrupted := &fakeProbeVirtualPad{version: probeViGEmBusDriverVersion, added: []int{2}}
	interruptRoot := privateProbeTestRoot(t)
	ctx, cancel := context.WithCancel(context.Background())
	go serveProbeVirtualPad(ctx, ProbePadSpec{Root: interruptRoot, Backend: probeViGEmBackend}, interrupted, listener.listen, ready, done, nil)
	if err := <-ready; err != nil {
		t.Fatal("startup", err)
	}
	replies := make(chan string, 1)
	go func() { replies <- listener.send(t, interruptRoot, "tap START 1") }()
	for len(interrupted.updatesSeen()) < 2 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if reply := <-replies; reply != "err input effect uncertain\n" {
		t.Fatalf("interrupted tap replied %q", reply)
	}
	if err := <-done; err == nil || !interrupted.gone || interrupted.updatesSeen()[len(interrupted.updatesSeen())-1] != (probeXUSBReport{}) {
		t.Fatalf("interrupted tap cleanup: %v", err)
	}

	for _, row := range []struct {
		name    string
		backend string
		system  *fakeProbeVirtualPad
		refusal string
	}{
		{"other backend", "uinput", &fakeProbeVirtualPad{version: probeViGEmBusDriverVersion, added: []int{0}}, "unsupported owned pad backend"},
		{"known consumer", probeViGEmBackend, &fakeProbeVirtualPad{version: probeViGEmBusDriverVersion, added: []int{0}, running: []string{"Steam.exe"}}, "known controller consumer is running: Steam.exe"},
		{"real XInput pad", probeViGEmBackend, &fakeProbeVirtualPad{version: probeViGEmBusDriverVersion, added: []int{1}, xinput: []int{0}}, "another controller device is present"},
		{"real joystick", probeViGEmBackend, &fakeProbeVirtualPad{version: probeViGEmBusDriverVersion, added: []int{0}, joysticks: 1}, "another controller device is present"},
		{"bus version", probeViGEmBackend, &fakeProbeVirtualPad{version: "1.22.0", added: []int{0}}, "ViGEmBus driver 1.21.442.0 is required"},
		{"three-part bus version", probeViGEmBackend, &fakeProbeVirtualPad{version: "1.21.442", added: []int{0}}, "ViGEmBus driver 1.21.442.0 is required"},
		{"second pad after add", probeViGEmBackend, &fakeProbeVirtualPad{version: probeViGEmBusDriverVersion, added: []int{0, 1}}, "controller devices differ"},
	} {
		system := row.system
		refusedRoot := privateProbeTestRoot(t)
		go serveProbeVirtualPad(context.Background(), ProbePadSpec{Root: refusedRoot, Backend: row.backend}, system, listener.listen, ready, done, nil)
		startErr, stopErr := <-ready, <-done
		if startErr == nil || !strings.Contains(startErr.Error(), row.refusal) || !errors.Is(stopErr, startErr) && stopErr.Error() != startErr.Error() {
			t.Fatalf("%s: startup %v, completion %v", row.name, startErr, stopErr)
		}
		if system.connected && !system.gone || slices.Contains(system.calls, "add") && !slices.Contains(system.calls, "remove") {
			t.Fatalf("%s: refused pad left a connection or target: %v", row.name, system.calls)
		}
		if entries, _ := os.ReadDir(refusedRoot); len(entries) != 0 {
			t.Fatalf("%s: refused pad wrote %v", row.name, entries)
		}
		if listener.served(refusedRoot) != nil {
			t.Fatalf("%s: refused pad reachable", row.name)
		}
	}
}
