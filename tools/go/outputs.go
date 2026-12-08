package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
)

// storedZip packs members into an uncompressed ZIP in sorted name order with
// zero modification times, so the same members always give the same bytes.
// The named executables carry the Unix mode 0755 (so unzip keeps them
// runnable); every other member carries no mode. Callers bound the member
// sizes; names are written as given (forward slashes, no leading slash).
func storedZip(members map[string][]byte, executables ...string) (*bytes.Buffer, error) {
	var packed bytes.Buffer
	archive := zip.NewWriter(&packed)
	for _, name := range slices.Sorted(maps.Keys(members)) {
		header := &zip.FileHeader{Name: name, Method: zip.Store}
		if slices.Contains(executables, name) {
			header.SetMode(0755)
		}
		file, err := archive.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err := file.Write(members[name]); err != nil {
			return nil, err
		}
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return &packed, nil
}

// writeNewFile streams a size/digest-bound artifact into an exclusive new file.
// A nonnil parent anchors creation, entry readback and owned cleanup to that
// caller-owned directory descriptor; nil preserves the original path behavior.
// verified comes from the readback handle and is cleared
// on any failure, including deferred Close. Parent durability belongs to callers.
func writeNewFile(path string, parent *os.File, data io.Reader, size int64, digest string, mode os.FileMode) (verified os.FileInfo, err error) {
	expected, err := hex.DecodeString(digest)
	if err != nil || len(expected) != sha256.Size || size < 0 || size == 1<<63-1 || data == nil {
		return nil, fmt.Errorf("standalone output requires a reader, size and full SHA256")
	}
	var file *os.File
	if parent == nil {
		file, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, mode)
	} else {
		file, err = openProbeFileAt(parent, filepath.Base(path), os.O_RDWR|os.O_CREATE|os.O_EXCL, mode)
	}
	if err != nil {
		return nil, err
	}
	owned, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	defer func() {
		if file != nil {
			if closeErr := file.Close(); err == nil {
				err = closeErr
			}
		}
		if err == nil {
			return
		}
		verified = nil
		if parent != nil {
			_ = removeProbeFileAt(parent, filepath.Base(path), owned)
		} else if current, statErr := os.Lstat(path); statErr == nil && os.SameFile(owned, current) {
			_ = os.Remove(path)
		}
	}()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(data, size+1))
	if err != nil {
		return nil, err
	}
	if n != size || !bytes.Equal(hash.Sum(nil), expected) {
		return nil, fmt.Errorf("standalone input size or digest mismatch")
	}
	if err = file.Sync(); err != nil {
		return nil, err
	}
	if runtime.GOOS == "windows" {
		// Windows finalizes last-write time when the last writing handle closes.
		err = file.Close()
		file = nil
		if err != nil {
			return nil, err
		}
		name := path
		if parent != nil {
			name = filepath.Base(path)
		}
		file, err = openProbeFileAt(parent, name, os.O_RDONLY, 0)
		if err != nil {
			return nil, err
		}
		opened, err := file.Stat()
		if err != nil || !opened.Mode().IsRegular() || !os.SameFile(owned, opened) {
			return nil, fmt.Errorf("standalone output readback identity or type mismatch")
		}
	} else if _, err = file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	hash.Reset()
	n, err = io.Copy(hash, io.LimitReader(file, size+1))
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil {
		return nil, err
	}
	var current os.FileInfo
	if parent == nil {
		current, err = os.Lstat(path)
	} else {
		var entry *os.File
		entry, err = openProbeFileAt(parent, filepath.Base(path), os.O_RDONLY, 0)
		if err == nil {
			current, err = entry.Stat()
			closeErr := entry.Close()
			if err == nil {
				err = closeErr
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if !os.SameFile(owned, after) || !os.SameFile(owned, current) || after.Size() != size || current.Size() != size || after.ModTime() != current.ModTime() || n != size || !bytes.Equal(hash.Sum(nil), expected) {
		return nil, fmt.Errorf("standalone output readback or identity mismatch")
	}
	return after, nil
}
