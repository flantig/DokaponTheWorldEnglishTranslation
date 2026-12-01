package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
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
