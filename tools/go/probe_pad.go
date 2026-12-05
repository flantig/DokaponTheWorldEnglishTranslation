package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// admit validates one logical-capture ACK against already admitted immutable
// transport/process facts. Live capture and saved replay share this pure gate;
// an F8 release acknowledgement is never a screenshot-completion acknowledgement.
func (effect *ProbeX11Effect) admit(ack []byte, captureID string, spec ProbeX11Spec, owned ProbeProcessRecord) error {
	*effect = ProbeX11Effect{}
	if len(ack) > 65536 || !bytes.HasPrefix(ack, []byte("ok ")) {
		return fmt.Errorf("private screenshot acknowledgement framing differs")
	}
	payload := bytes.TrimSpace(ack[3:])
	if err := checkJSON(checkedJSON{raw: payload, allObjects: true, text: true, requiredByDepth: map[int][]string{1: {"pressed"}}, nonNullByDepth: map[int][]string{1: {"pressed"}}, aliasesByDepth: map[int][]string{1: {"pressed"}}}); err != nil {
		return err
	}
	var decoded ProbeX11Effect
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	if decoded.CaptureID != captureID || !regexp.MustCompile(probeCaptureIDPattern).MatchString(captureID) {
		return fmt.Errorf("private screenshot acknowledgement belongs to another capture")
	}
	if decoded.Display != spec.Display || decoded.AuthoritySHA != spec.Authority.SHA256 || decoded.Server.PID != spec.Server.PID || decoded.Server.Starttime != spec.Server.Starttime || !slices.Equal(decoded.Server.Cmdline, spec.Server.Cmdline) {
		return fmt.Errorf("private screenshot server or credential identity differs")
	}
	if decoded.Window < 2 || decoded.ClientPID != owned.PID || decoded.Target.PID != owned.PID || decoded.Target.Starttime != owned.Starttime || decoded.Target.PINESocket != owned.PINESocket || decoded.Target.PINESlot != owned.PINESlot || decoded.Target.EnvironmentSHA256 != owned.EnvironmentSHA256 || !slices.Equal(decoded.Target.Cmdline, owned.Cmdline) {
		return fmt.Errorf("private screenshot window or owned native identity differs")
	}
	if !decoded.ForwardersOff || decoded.Pressed || !slices.Equal(decoded.Keys, []string{"F8"}) {
		return fmt.Errorf("private screenshot key release or input isolation differs")
	}
	*effect = decoded
	return nil
}

// probePadLinuxOnly is the refusal of the Linux pad services elsewhere.
const probePadLinuxOnly = "the owned event-sink, uinput and private X11 pad services require Linux"

// probePadConn is one framed owned pad request on any transport: Write the
// command, CloseWrite to submit it, then Read the one-line reply to EOF.
// *net.UnixConn is the Linux form.
type probePadConn interface {
	io.ReadWriteCloser
	CloseWrite() error
	SetDeadline(time.Time) error
}

// probePadCommand is one parsed owned pad request.
type probePadCommand struct {
	op        string // tap, releaseall or quit
	names     []string
	duration  time.Duration
	captureID string
}

// parseProbePadCommand applies the owned pad grammar shared by every pad
// service: "tap NAMES SECONDS" (NAMES joined by +, 0.01 to 1 s; private-x11
// adds a GUIDE capture ID), "releaseall" (every held name, sorted) and
// "quit". A read error, a payload over 256 bytes, unknown or repeated names
// refuse; quit is honoured even after a read error, as the services always
// have.
func parseProbePadCommand(command []byte, readErr error, layout ProbePadLayout, backend string, held map[string]bool) (probePadCommand, bool) {
	fields := strings.Fields(string(command))
	parsed := probePadCommand{names: []string{}}
	valid := readErr == nil && len(command) <= 256
	switch {
	case (len(fields) == 3 || backend == "private-x11" && len(fields) == 4) && fields[0] == "tap":
		parsed.op = "tap"
		if len(fields) == 4 {
			parsed.captureID = fields[3]
			valid = valid && fields[1] == "GUIDE" && regexp.MustCompile(probeCaptureIDPattern).MatchString(parsed.captureID)
		}
		parsed.names = strings.Split(strings.ToUpper(fields[1]), "+")
		seconds, err := strconv.ParseFloat(fields[2], 64)
		if err != nil || math.IsNaN(seconds) || math.IsInf(seconds, 0) || seconds < 0.01 || seconds > 1 {
			valid = false
		} else {
			parsed.duration = time.Duration(seconds * float64(time.Second))
		}
	case len(fields) == 1 && fields[0] == "releaseall":
		parsed.op = "releaseall"
		for name := range held {
			parsed.names = append(parsed.names, name)
		}
		slices.Sort(parsed.names)
	case len(fields) == 1 && fields[0] == "quit":
		return probePadCommand{op: "quit", names: []string{}}, true
	default:
		valid = false
	}
	seen := map[string]bool{}
	for _, name := range parsed.names {
		if _, ok := layout.Buttons[name]; !ok || seen[name] {
			valid = false
		}
		if backend == "private-x11" && layout.Buttons[name].KeyboardBinding == "" {
			valid = false
		}
		seen[name] = true
	}
	if backend == "private-x11" && len(fields) >= 3 {
		valid = valid && len(parsed.names) == 1 && (parsed.names[0] != "GUIDE" || parsed.captureID != "")
	}
	return parsed, valid
}

// reportProbePadRefusal reports a pad that never started: no claim, no
// removal, the same error for startup and completion, so lifecycle cleanup
// finishes normally.
func reportProbePadRefusal(spec ProbePadSpec, err error, ready chan<- error, done chan<- error, removed *ProbeArtifactClaim) {
	if removed != nil {
		*removed = ProbeArtifactClaim{}
	}
	if spec.Published != nil {
		*spec.Published = ProbeArtifactClaim{}
	}
	ready <- err
	done <- err
}

// probePadBackend resolves a profile's pad backend ("" is the event sink) and
// refuses one this platform cannot serve: the owned pad services off Linux,
// ViGEm off Windows. Lifecycle and sequence admission share it.
func probePadBackend(requested string) (string, error) {
	backend := requested
	switch backend {
	case "":
		backend = "event-sink"
	case "event-sink", "uinput", "private-x11", probeViGEmBackend:
	default:
		return "", fmt.Errorf("unsupported owned pad backend")
	}
	switch {
	case backend == probeViGEmBackend && runtime.GOOS != "windows":
		return "", fmt.Errorf("the vigem-x360 pad backend requires Windows")
	case backend != probeViGEmBackend && probePadUnavailable != "":
		return "", errors.New(probePadUnavailable)
	}
	return backend, nil
}
