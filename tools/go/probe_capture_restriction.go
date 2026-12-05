package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// probeCaptureRestriction is the one snaps folder a refuse-capture step has
// restricted (plan 1.7a), between its journaled open event and its restore.
// probeFileAuthority accepts the restricted mode only for that folder while
// the restriction is open; anywhere else, after a crash, at replay or at a
// continuation start the restricted folder stays a lost-root refusal.
var probeCaptureRestriction struct {
	sync.Mutex
	open     bool
	identity [2]uint64
}

// probeCaptureRestricted reports whether identity is the folder of the open
// capture restriction.
func probeCaptureRestricted(identity [2]uint64) bool {
	probeCaptureRestriction.Lock()
	defer probeCaptureRestriction.Unlock()
	return probeCaptureRestriction.open && probeCaptureRestriction.identity == identity
}

// restrictProbeSnapshots withholds write access to the emulator's snaps
// folder for one bounded capture. It journals the open event durably first,
// then restricts the folder through a held handle (restrictProbeDirectory,
// never by path). The returned restore lifts the restriction through the same
// handle and journals the restore; the caller runs it on every exit path
// before the card flush is hashed. A failed restore leaves a lost root.
func restrictProbeSnapshots(root string, journal *ProbeEventJournal, snapshots, nonce string) (restore func() error, err error) {
	directory, err := openProbeDirectory(snapshots, true)
	if err != nil {
		return nil, err
	}
	info, err := directory.Stat()
	var identity [2]uint64
	if err == nil {
		identity, _, _, err = probeFileAuthority(snapshots, info, probePrivateDirectory)
	}
	if current, statErr := os.Lstat(snapshots); err == nil && (statErr != nil || !os.SameFile(info, current)) {
		err = fmt.Errorf("snaps folder changed while opening")
	}
	journalState := func(state string) error {
		event, _ := json.Marshal(struct {
			Event   string `json:"event"`
			EventID int    `json:"event_id"`
			Time    string `json:"time"`
			State   string `json:"state"`
			Folder  string `json:"folder"`
			Nonce   string `json:"nonce"`
		}{"go-capture-restriction", len(journal.Events) + 1, time.Now().UTC().Format("2006-01-02T15:04:05-0700"), state, snapshots, nonce})
		_, err := publishProbeEvent(root, journal, event)
		return err
	}
	if err == nil {
		err = journalState("open")
	}
	if err != nil {
		_ = directory.Close()
		return nil, err
	}
	probeCaptureRestriction.Lock()
	probeCaptureRestriction.open, probeCaptureRestriction.identity = true, identity
	probeCaptureRestriction.Unlock()
	restore = func() error {
		defer directory.Close()
		restoreErr := restoreProbeDirectory(directory)
		probeCaptureRestriction.Lock()
		probeCaptureRestriction.open = false
		probeCaptureRestriction.Unlock()
		if restoreErr == nil {
			if after, statErr := directory.Stat(); statErr != nil {
				restoreErr = statErr
			} else if _, _, _, authorityErr := probeFileAuthority(snapshots, after, probePrivateDirectory); authorityErr != nil {
				restoreErr = authorityErr
			}
		}
		state := "restored"
		if restoreErr != nil {
			state = "restore-failed"
		}
		return errors.Join(restoreErr, journalState(state))
	}
	if err := restrictProbeDirectory(directory); err != nil {
		return nil, errors.Join(err, restore())
	}
	return restore, nil
}
