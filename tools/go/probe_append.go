package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
)

// probeAppendTailBytes is how much of an append file's end stays in memory to
// detect a rewrite near the end before the next append.
const probeAppendTailBytes = 4096

// probeAppendFile is one owned append-only run file (events.jsonl or
// frames.csv), held open for the run. It keeps the identity facts after the
// last append, the size, the last 4 KiB and a running SHA-256 of the whole
// file, so an append reads back only the range it wrote. The accounting
// commit checks the range; the periodic audit rehashes the whole file against
// the running hash.
type probeAppendFile struct {
	path   string
	budget *ProbeArtifactBudget // records a tampering refusal; may be nil
	file   *os.File
	state  probeObservation
	size   int64
	tail   []byte
	hash   hash.Hash
}

// adopt takes ownership of a file the caller has just created with exactly
// data, opening it for reading and appending through the given parent.
func (f *probeAppendFile) adopt(budget *ProbeArtifactBudget, parent *os.File, path string, data []byte, created os.FileInfo) error {
	var file *os.File
	var err error
	if parent == nil {
		file, err = os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0)
	} else {
		file, err = openProbeFileAt(parent, filepath.Base(path), os.O_RDWR|os.O_APPEND, 0)
	}
	if err != nil {
		return err
	}
	opened, err := file.Stat()
	if err != nil || created == nil || !os.SameFile(opened, created) || opened.Size() != int64(len(data)) {
		_ = file.Close()
		return fmt.Errorf("owned append file changed after creation: %s", path)
	}
	state, err := observeProbeState(path, created, probeObserveHot)
	if err != nil {
		_ = file.Close()
		return err
	}
	f.path, f.budget, f.file, f.state, f.size = path, budget, file, state, int64(len(data))
	f.hash = sha256.New()
	f.hash.Write(data)
	f.tail = bytes.Clone(data[max(0, len(data)-probeAppendTailBytes):])
	return nil
}

// close releases the held descriptor; the facts stay for reporting.
func (f *probeAppendFile) close() {
	if f.file != nil {
		_ = f.file.Close()
		f.file = nil
	}
}

// fullSHA256 is the running hash of everything appended so far.
func (f *probeAppendFile) fullSHA256() string {
	return hex.EncodeToString(f.hash.Sum(nil))
}

// append writes data after proving the file is still exactly what this owner
// last wrote: the held descriptor and the path name the same inode, with the
// recorded size, modification time, change time and mode, one link, private
// ownership, and an unchanged last 4 KiB. It fsyncs and reads back only the
// appended range. It returns the offset the data starts at and the facts seen
// before the append, which the accounting commit ties to its last commit.
// A failure after the write leaves the facts unadvanced, so every later
// append refuses: a partial append is never retried.
func (f *probeAppendFile) append(data []byte) (from int64, prior probeObservation, err error) {
	if f.file == nil || f.state.info == nil {
		return 0, prior, fmt.Errorf("owned append file is not open: %s", f.path)
	}
	held, heldErr := f.file.Stat()
	named, namedErr := os.Lstat(f.path)
	// Tampering is a refusal with the file's facts, recorded in the budget so
	// the lifecycle journals it like any other refused file.
	refuse := func(rule, message string) error {
		if namedErr != nil {
			return fmt.Errorf("%s: %s", message, f.path)
		}
		refusal := newProbeArtifactRefusal(rule, message, f.path, named)
		if f.budget != nil {
			f.budget.recordRefusals([]*probeArtifactRefusal{refusal})
		}
		return refusal
	}
	if heldErr != nil || namedErr != nil || !os.SameFile(held, named) || !os.SameFile(held, f.state.info) {
		return 0, prior, refuse("append-replaced", "owned append file identity changed")
	}
	current, observeErr := observeProbeState(f.path, named, probeObserveHot)
	if observeErr != nil {
		return 0, prior, observeErr
	}
	if named.Size() != f.size || !probeSameState(current, f.state) {
		return 0, prior, refuse("append-changed", "owned append file changed since its last append")
	}
	_, links, _, authorityErr := probeFileAuthority(f.path, named, probePrivateFile)
	if authorityErr != nil || links != 1 {
		return 0, prior, refuse("append-foreign", "owned append file is not its exclusive private file")
	}
	tail := make([]byte, len(f.tail))
	if _, err := f.file.ReadAt(tail, f.size-int64(len(tail))); err != nil || !bytes.Equal(tail, f.tail) {
		return 0, prior, refuse("append-tail", "owned append file tail changed")
	}
	from = f.size
	if _, err := f.file.Write(data); err != nil {
		return 0, prior, fmt.Errorf("owned append is partial: %s", f.path)
	}
	if err := f.file.Sync(); err != nil {
		return 0, prior, fmt.Errorf("owned append durability unknown: %s", f.path)
	}
	readback := make([]byte, len(data))
	after, statErr := os.Lstat(f.path)
	if _, err := f.file.ReadAt(readback, from); err != nil || !bytes.Equal(readback, data) || statErr != nil || !os.SameFile(after, named) || after.Size() != from+int64(len(data)) {
		return 0, prior, fmt.Errorf("owned append readback differs: %s", f.path)
	}
	state, err := observeProbeState(f.path, after, probeObserveHot)
	if err != nil || state.info.Size() != after.Size() {
		return 0, prior, errors.Join(err, fmt.Errorf("owned append state after write is unknown: %s", f.path))
	}
	prior = f.state
	f.state, f.size = state, after.Size()
	f.hash.Write(data)
	f.tail = append(f.tail, data...)
	f.tail = bytes.Clone(f.tail[max(0, len(f.tail)-probeAppendTailBytes):])
	return from, prior, nil
}

// appendClaim is the accounting commit claim for the range the last append
// wrote: its hash is the range hash, and FullSHA256 is the running whole-file
// hash the audit checks.
func (f *probeAppendFile) appendClaim(claim ProbeArtifactClaim, from int64, prior probeObservation, data []byte) ProbeArtifactClaim {
	claim.ExpectedInfo, claim.ExpectedSHA256 = f.state.info, fmt.Sprintf("%x", sha256.Sum256(data))
	claim.AppendedFrom, claim.AppendPrior, claim.FullSHA256 = from, prior, f.fullSHA256()
	return claim
}
