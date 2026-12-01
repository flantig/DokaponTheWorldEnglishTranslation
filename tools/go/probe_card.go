package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"path"
	"sort"
)

// parsePS2Card lists every live directory and file of a PS2 memory card image
// from its bytes alone: superblock, indirect FAT, then the tree from the root.
//
// The image may be raw (page_len bytes per page) or carry the ECC spare area
// after each page (page_len/32 more bytes); the size must match one of them
// exactly. Spare bytes are skipped, not verified. Any cluster reached twice is
// refused, which covers FAT loops, cross-linked chains and directory cycles.
// Deleted entries (exists bit clear) are not reported.
func parsePS2Card(image []byte) (CardSuperblock, []CardEntry, error) {
	var super CardSuperblock
	if len(image) < ps2CardEntrySize || string(image[:len(ps2CardMagic)]) != ps2CardMagic {
		return super, nil, fmt.Errorf("card image lacks the PS2 memory card superblock magic")
	}
	le := binary.LittleEndian
	super = CardSuperblock{
		Version:         string(bytes.TrimRight(image[0x1c:0x28], "\x00 ")),
		PageLen:         int(le.Uint16(image[0x28:])),
		PagesPerCluster: int(le.Uint16(image[0x2a:])),
		PagesPerBlock:   int(le.Uint16(image[0x2c:])),
		ClustersPerCard: int(le.Uint32(image[0x30:])),
		AllocOffset:     int(le.Uint32(image[0x34:])),
		AllocEnd:        int(le.Uint32(image[0x38:])),
		RootDirCluster:  int(le.Uint32(image[0x3c:])),
		CardType:        int(image[0x150]),
		CardFlags:       int(image[0x151]),
	}
	if super.PageLen != 512 && super.PageLen != 1024 || super.PagesPerCluster < 1 || super.PagesPerCluster > 16 || super.ClustersPerCard < 1 || super.ClustersPerCard > 1<<16 {
		return super, nil, fmt.Errorf("card superblock geometry is malformed")
	}
	pages := super.ClustersPerCard * super.PagesPerCluster
	switch len(image) {
	case pages * super.PageLen:
	case pages * (super.PageLen + super.PageLen/32):
		super.SpareBytesPerPage = super.PageLen / 32
	default:
		return super, nil, fmt.Errorf("card image size %d matches neither the raw nor the ECC layout of its superblock", len(image))
	}
	if super.AllocOffset < 1 || super.AllocEnd < 1 || super.AllocOffset+super.AllocEnd > super.ClustersPerCard {
		return super, nil, fmt.Errorf("card allocatable range is outside the card")
	}

	// Drop the spare areas once so every cluster is a plain slice.
	clusterSize := super.PageLen * super.PagesPerCluster
	logical := make([]byte, 0, pages*super.PageLen)
	for page := 0; page < pages; page++ {
		start := page * (super.PageLen + super.SpareBytesPerPage)
		logical = append(logical, image[start:start+super.PageLen]...)
	}

	// Flatten the two-level FAT: superblock indirect list, indirect cluster, FAT cluster.
	perCluster := clusterSize / 4
	fat := make([]uint32, super.AllocEnd)
	for cluster := range fat {
		indirect := cluster / perCluster / perCluster
		if indirect >= ps2CardIndirectMax {
			return super, nil, fmt.Errorf("card FAT needs more indirect clusters than the superblock holds")
		}
		indirectCluster := int(le.Uint32(image[0x50+4*indirect:]))
		if indirectCluster >= super.ClustersPerCard {
			return super, nil, fmt.Errorf("card indirect FAT cluster %d is out of range", indirectCluster)
		}
		fatCluster := int(le.Uint32(logical[indirectCluster*clusterSize+4*(cluster/perCluster%perCluster):]))
		if fatCluster >= super.ClustersPerCard {
			return super, nil, fmt.Errorf("card FAT cluster %d is out of range", fatCluster)
		}
		fat[cluster] = le.Uint32(logical[fatCluster*clusterSize+4*(cluster%perCluster):])
		if fat[cluster]&ps2CardAllocated != 0 {
			super.AllocatedClusters++
		}
	}

	// Breadth-first walk. A nil record marks the root, whose own "." entry
	// supplies its metadata and entry count once its first cluster is read.
	type pendingEntry struct {
		path   string
		record []byte
	}
	queue := []pendingEntry{{path: "/"}}
	owner := map[uint32]string{}
	seen := map[string]bool{"/": true}
	var entries []CardEntry
	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]
		first := uint32(super.RootDirCluster)
		if item.record != nil {
			first = le.Uint32(item.record[0x10:])
		}
		var data []byte
		clusters := 0
		for cluster := first; cluster != ps2CardChainEnd; clusters++ {
			if int64(cluster) >= int64(super.AllocEnd) {
				return super, nil, fmt.Errorf("card entry %s reaches out-of-range cluster %d", item.path, cluster)
			}
			if other, taken := owner[cluster]; taken {
				return super, nil, fmt.Errorf("card entry %s reaches cluster %d already used by %s (FAT loop or cross-link)", item.path, cluster, other)
			}
			owner[cluster] = item.path
			start := (super.AllocOffset + int(cluster)) * clusterSize
			data = append(data, logical[start:start+clusterSize]...)
			next := fat[cluster]
			if next&ps2CardAllocated == 0 {
				return super, nil, fmt.Errorf("card entry %s reaches unallocated cluster %d", item.path, cluster)
			}
			if next != ps2CardChainEnd {
				next &^= ps2CardAllocated
			}
			cluster = next
		}
		if item.record == nil {
			if len(data) < ps2CardEntrySize {
				return super, nil, fmt.Errorf("card root directory is empty")
			}
			item.record = data[:ps2CardEntrySize]
		}
		record := item.record
		mode := le.Uint16(record)
		entry := CardEntry{Path: item.path, Mode: fmt.Sprintf("0x%04x", mode), Length: int(le.Uint32(record[4:])), FirstCluster: int64(first), Clusters: clusters}
		for _, stamp := range []struct {
			text   *string
			offset int
		}{{&entry.Created, 0x08}, {&entry.Modified, 0x18}} {
			raw := record[stamp.offset:]
			*stamp.text = fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02d", le.Uint16(raw[6:]), raw[5], raw[4], raw[3], raw[2], raw[1])
		}
		switch {
		case mode&ps2CardModeDir != 0:
			entry.Kind = "directory"
			if entry.Length < 0 || entry.Length > len(data)/ps2CardEntrySize {
				return super, nil, fmt.Errorf("card directory %s declares %d entries beyond its %d clusters", item.path, entry.Length, clusters)
			}
			for index := 0; index < entry.Length; index++ {
				child := data[index*ps2CardEntrySize : (index+1)*ps2CardEntrySize]
				name, _, _ := bytes.Cut(child[0x40:0x60], []byte{0})
				if le.Uint16(child)&ps2CardModeExists == 0 || index < 2 && (string(name) == "." || string(name) == "..") {
					continue
				}
				childPath := path.Join(item.path, string(name))
				if len(name) == 0 || bytes.ContainsRune(name, '/') || seen[childPath] {
					return super, nil, fmt.Errorf("card directory %s has an empty, nested or repeated name at entry %d", item.path, index)
				}
				seen[childPath] = true
				queue = append(queue, pendingEntry{path: childPath, record: child})
			}
		case mode&ps2CardModeFile != 0:
			entry.Kind = "file"
			if entry.Length < 0 || entry.Length > len(data) {
				return super, nil, fmt.Errorf("card file %s declares %d bytes beyond its %d clusters", item.path, entry.Length, clusters)
			}
			entry.SHA256 = fmt.Sprintf("%x", sha256.Sum256(data[:entry.Length]))
		default:
			return super, nil, fmt.Errorf("card entry %s is neither a file nor a directory", item.path)
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return super, entries, nil
}

// compareCardDirectories reads two card images read-only and reports both
// listings plus the entries added, removed and changed from before to after.
// It is evidence from card bytes only: no UI, controller or event input.
func compareCardDirectories(beforePath, afterPath string) (CardDirectoryReport, error) {
	report := CardDirectoryReport{Added: []CardEntry{}, Removed: []CardEntry{}, Changed: []CardChange{}}
	for _, side := range []struct {
		path  string
		image *CardImage
	}{{beforePath, &report.Before}, {afterPath, &report.After}} {
		data, err := readInput(side.path, 16<<20)
		if err != nil {
			return report, err
		}
		super, entries, err := parsePS2Card(data)
		if err != nil {
			return report, fmt.Errorf("%s: %w", side.path, err)
		}
		*side.image = CardImage{Path: side.path, Size: len(data), SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Superblock: super, Entries: entries}
	}
	before := map[string]CardEntry{}
	for _, entry := range report.Before.Entries {
		before[entry.Path] = entry
	}
	for _, entry := range report.After.Entries {
		old, existed := before[entry.Path]
		delete(before, entry.Path)
		relocated := old
		relocated.FirstCluster = entry.FirstCluster
		switch {
		case !existed:
			report.Added = append(report.Added, entry)
		case relocated != entry:
			report.Changed = append(report.Changed, CardChange{Before: old, After: entry})
		}
	}
	for _, entry := range report.Before.Entries {
		if _, removed := before[entry.Path]; removed {
			report.Removed = append(report.Removed, entry)
		}
	}
	return report, nil
}
