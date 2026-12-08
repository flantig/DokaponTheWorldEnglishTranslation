package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The Windows pad backend drives one ViGEmBus X360 target. Its driver and the
// machine checks sit behind probeVirtualPadSystem so the backend logic (command
// grammar, neutral reports, refusals and cleanup) runs in Linux tests with a
// fake; probe_pad_vigem_windows.go supplies the ViGEmClient.dll system.
//
// ViGEm is not co-running isolation: any XInput or SDL consumer on the machine
// sees the virtual pad. The single-owner policy, the producer check and the
// known-consumer check below are what keep the pad to PCSX2 alone.
const (
	probeViGEmBackend = "vigem-x360"
	// probeViGEmBusDriverVersion is the four-part ViGEmBus.sys file version.
	// The ViGEmBus 1.22.0 release setup installs driver 1.21.442.0.
	probeViGEmBusDriverVersion = "1.21.442.0"
)

// probeXUSBReport is XUSB_REPORT, the full X360 input state ViGEm sends.
type probeXUSBReport struct {
	Buttons                            uint16
	LeftTrigger, RightTrigger          uint8
	ThumbLX, ThumbLY, ThumbRX, ThumbRY int16
}

// probeXUSBButtons maps the layout's SDL bindings to XUSB_BUTTON bits. The
// triggers are full-scale presses of bLeftTrigger and bRightTrigger.
var probeXUSBButtons = map[string]uint16{
	"SDL-0/DPadUp": 0x0001, "SDL-0/DPadDown": 0x0002, "SDL-0/DPadLeft": 0x0004, "SDL-0/DPadRight": 0x0008,
	"SDL-0/Start": 0x0010, "SDL-0/Back": 0x0020, "SDL-0/LeftStick": 0x0040, "SDL-0/RightStick": 0x0080,
	"SDL-0/LeftShoulder": 0x0100, "SDL-0/RightShoulder": 0x0200, "SDL-0/Guide": 0x0400,
	"SDL-0/FaceSouth": 0x1000, "SDL-0/FaceEast": 0x2000, "SDL-0/FaceWest": 0x4000, "SDL-0/FaceNorth": 0x8000,
}

// probeKnownPadConsumers are image names of programs that read or remap
// controllers system-wide. The check is a heuristic: it knows only these names.
var probeKnownPadConsumers = []string{"steam.exe", "steamwebhelper.exe", "ds4windows.exe", "dsx.exe", "rewasd.exe", "rewasdengine.exe", "rewasdservice.exe", "rewasdtray.exe"}

// probeVirtualPadSystem is the driver and host seam of the ViGEm backend.
// controllers reports the connected XInput user indices and the number of
// connected joystick devices (any producer, XInput or not).
type probeVirtualPadSystem interface {
	busVersion() (string, error)
	controllers() (xinput []int, joysticks int, err error)
	processes() ([]string, error)
	connect() error
	addX360() (userIndex int, err error)
	update(report probeXUSBReport) error
	remove() error
	disconnect() error
}

// probeXUSBState is the report for the held names: a neutral report when
// nothing is held.
func probeXUSBState(layout ProbePadLayout, held map[string]bool) probeXUSBReport {
	var report probeXUSBReport
	for name := range held {
		binding := layout.Buttons[name].SDLBinding
		switch binding {
		case "SDL-0/+LeftTrigger":
			report.LeftTrigger = math.MaxUint8
		case "SDL-0/+RightTrigger":
			report.RightTrigger = math.MaxUint8
		default:
			report.Buttons |= probeXUSBButtons[binding]
		}
	}
	return report
}

// checkProbePadMachine refuses a known controller consumer and, before the
// virtual target exists, any controller producer; after it exists, the only
// XInput controller must be the target's own user index.
func checkProbePadMachine(system probeVirtualPadSystem, userIndex int) error {
	running, err := system.processes()
	if err != nil {
		return fmt.Errorf("controller consumer process list unavailable: %w", err)
	}
	for _, image := range running {
		if slices.Contains(probeKnownPadConsumers, strings.ToLower(image)) {
			return fmt.Errorf("known controller consumer is running: %s (the check knows only its listed image names)", image)
		}
	}
	xinput, joysticks, err := system.controllers()
	switch {
	case err != nil:
		return fmt.Errorf("controller device list unavailable: %w", err)
	case userIndex < 0 && (len(xinput) != 0 || joysticks != 0):
		return fmt.Errorf("another controller device is present (XInput %v, joysticks %d)", xinput, joysticks)
	case userIndex >= 0 && (!slices.Equal(xinput, []int{userIndex}) || joysticks > 1):
		return fmt.Errorf("controller devices differ from the one virtual pad (XInput %v, joysticks %d)", xinput, joysticks)
	}
	return nil
}

// probePadExchange is the service end of one framed request on the Windows
// in-process transport: the command half, read to EOF, and the reply half.
type probePadExchange struct {
	command, reply net.Conn
}

// probePadListen registers the service of root, bound to token (the SHA-256
// of the pad-device.json it published), and returns the exchanges it serves
// and the function that unregisters it.
type probePadListen func(root, token string) (<-chan probePadExchange, func(), error)

// serveProbeVirtualPad is the ViGEm X360 pad service. Startup refuses a
// known consumer, any other controller, a different bus version or a missing
// target, then publishes pad-device.json like the Linux backends and
// registers through listen. Every action ends in a report of what is still
// held, which is neutral after each tap and releaseall; cleanup unregisters,
// sends a neutral report, removes the target and proves its XInput slot is
// gone. There is no socket, so removed stays empty.
func serveProbeVirtualPad(ctx context.Context, spec ProbePadSpec, system probeVirtualPadSystem, listen probePadListen, ready chan<- error, done chan<- error, removed *ProbeArtifactClaim) {
	if removed != nil {
		*removed = ProbeArtifactClaim{}
	}
	if spec.Published != nil {
		*spec.Published = ProbeArtifactClaim{}
	}
	fail := func(err error) {
		ready <- err
		done <- err
	}
	var layout ProbePadLayout
	if err := json.Unmarshal(probePadLayout, &layout); err != nil {
		fail(err)
		return
	}
	if spec.Backend != probeViGEmBackend {
		fail(fmt.Errorf("unsupported owned pad backend"))
		return
	}
	for name, button := range layout.Buttons {
		if _, mapped := probeXUSBButtons[button.SDLBinding]; !mapped && button.SDLBinding != "SDL-0/+LeftTrigger" && button.SDLBinding != "SDL-0/+RightTrigger" {
			fail(fmt.Errorf("pad layout button %s has no X360 mapping", name))
			return
		}
	}
	info, err := os.Lstat(spec.Root)
	resolved, resolveErr := filepath.EvalSymlinks(spec.Root)
	if err != nil || resolveErr != nil || resolved != spec.Root || !info.IsDir() {
		fail(fmt.Errorf("owned pad requires a private canonical root"))
		return
	}
	if _, _, _, err := probeFileAuthority(spec.Root, info, probePrivateDirectory); err != nil {
		fail(fmt.Errorf("owned pad root has another owner"))
		return
	}
	if err := checkProbePadMachine(system, -1); err != nil {
		fail(err)
		return
	}
	version, err := system.busVersion()
	if err != nil || version != probeViGEmBusDriverVersion {
		fail(fmt.Errorf("ViGEmBus driver %s is required, found %q: %v", probeViGEmBusDriverVersion, version, err))
		return
	}
	if err := system.connect(); err != nil {
		fail(fmt.Errorf("ViGEmBus connection failed: %w", err))
		return
	}
	userIndex, err := system.addX360()
	added := err == nil
	if err == nil {
		err = checkProbePadMachine(system, userIndex)
	}
	if err == nil {
		err = system.update(probeXUSBReport{})
	}
	var token string
	if err == nil {
		planBytes, _ := json.Marshal(map[string]any{"source_format": "go-owned-pad-v1", "backend": spec.Backend, "bus_version": version, "xinput_user_index": userIndex, "client_sha256": spec.ViGEmClient.SHA256, "layout_sha256": fmt.Sprintf("%x", sha256.Sum256(probePadLayout)), "layout": json.RawMessage(probePadLayout)})
		token = fmt.Sprintf("%x", sha256.Sum256(planBytes))
		var verified os.FileInfo
		verified, err = writeNewFile(filepath.Join(spec.Root, "pad-device.json"), spec.DeviceParent, bytes.NewReader(planBytes), int64(len(planBytes)), token, 0600)
		if err == nil && spec.Published != nil {
			if spec.DeviceParent == nil {
				err = fmt.Errorf("accounted pad setup requires its pinned parent")
			} else {
				err = spec.DeviceParent.Sync()
			}
			if err == nil {
				path := filepath.Join(spec.Root, "pad-device.json")
				*spec.Published = ProbeArtifactClaim{ID: "artifact:" + path, Path: path, Class: probeArtifactNormal, MaxFinalBytes: uint64(len(planBytes)), ExpectedInfo: verified, ExpectedSHA256: token}
			}
		}
	}
	var exchanges <-chan probePadExchange
	unregister := func() {}
	if err == nil {
		exchanges, unregister, err = listen(spec.Root, token)
	}
	if err != nil {
		if added {
			err = errors.Join(err, system.remove())
		}
		fail(errors.Join(err, system.disconnect()))
		return
	}
	held := map[string]bool{}
	var result error
	ready <- nil
service:
	for {
		var exchange probePadExchange
		select {
		case <-ctx.Done():
			break service
		case exchange = <-exchanges:
		}
		deadline := time.Now().Add(time.Second)
		_ = exchange.command.SetDeadline(deadline)
		_ = exchange.reply.SetDeadline(deadline)
		command, readErr := io.ReadAll(io.LimitReader(exchange.command, 257))
		_ = exchange.command.Close()
		// A tap may hold for up to 1 s, so the reply gets its own deadline.
		answer := func(reply string) {
			_ = exchange.reply.SetDeadline(time.Now().Add(time.Second))
			_, _ = io.WriteString(exchange.reply, reply)
			_ = exchange.reply.Close()
		}
		parsed, valid := parseProbePadCommand(command, readErr, layout, spec.Backend, held)
		if parsed.op == "quit" {
			answer("ok\n")
			break service
		}
		if !valid {
			answer("err invalid owned pad command\n")
			continue
		}
		if parsed.duration > 0 {
			for _, name := range parsed.names {
				held[name] = true
			}
			if result = system.update(probeXUSBState(layout, held)); result == nil {
				timer := time.NewTimer(parsed.duration)
				select {
				case <-timer.C:
				case <-ctx.Done():
				}
				timer.Stop()
				// A tap cut short by cancellation did not hold for its duration.
				if ctx.Err() != nil {
					result = fmt.Errorf("owned pad tap interrupted: %w", ctx.Err())
				}
			}
		}
		if result == nil {
			for _, name := range parsed.names {
				delete(held, name)
			}
			result = system.update(probeXUSBState(layout, held))
		}
		if result != nil {
			answer("err input effect uncertain\n")
			break service
		}
		answer("ok\n")
	}
	unregister()
	result = errors.Join(result, system.update(probeXUSBReport{}), system.remove())
	// The driver may report the slot for a moment after removal; poll up to 1 s.
	xinput, _, err := system.controllers()
	for deadline := time.Now().Add(time.Second); err == nil && slices.Contains(xinput, userIndex) && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
		xinput, _, err = system.controllers()
	}
	if err != nil || slices.Contains(xinput, userIndex) {
		result = errors.Join(result, fmt.Errorf("virtual pad removal is unproven (XInput %v): %v", xinput, err))
	}
	done <- errors.Join(result, system.disconnect())
}
