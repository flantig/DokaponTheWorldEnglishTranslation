package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCardDirectory drives the CLI over a 16-cluster synthetic card: superblock,
// one indirect cluster, one FAT cluster, then the Dokapon save directory with
// its data file (fragmented around relative cluster 6) and optionally file2 in
// a 10-cluster allocatable area starting at cluster 3. The data file opens with
// 20 preview records: File 1 and File 20 occupied, File 2 only with file2.
func TestCardDirectory(t *testing.T) {
	const clusterSize, allocOffset = 1024, 3
	le := binary.LittleEndian
	const save = "BISLPM-65750DOKAPON"
	dataOffset := (allocOffset + 4) * clusterSize
	build := func(withFile2, spare bool, mutate func(logical []byte)) []byte {
		logical := make([]byte, 16*clusterSize)
		copy(logical, ps2CardMagic)
		copy(logical[0x1c:], "1.2.0.0")
		le.PutUint16(logical[0x28:], 512)
		le.PutUint16(logical[0x2a:], 2)
		le.PutUint16(logical[0x2c:], 16)
		le.PutUint32(logical[0x30:], 16)
		le.PutUint32(logical[0x34:], allocOffset)
		le.PutUint32(logical[0x38:], 10)
		le.PutUint32(logical[0x50:], 1)
		logical[0x150], logical[0x151] = 2, 0x2b
		le.PutUint32(logical[1*clusterSize:], 2)
		chains := []uint32{0x80000001, ps2CardChainEnd, 0x80000003, ps2CardChainEnd, 0x80000005, 0x80000007, 0x7FFFFFFF, 0x80000008, ps2CardChainEnd, 0x7FFFFFFF}
		payload := append(make([]byte, 3600), bytes.Repeat([]byte("dokapon"), 15)[:100]...)
		copy(payload, []byte{1, 0, 0, 0, 11, 14, 4, 0})
		copy(payload[19*180:], []byte{1, 0, 0, 0, 1, 1, 0, 0})
		if withFile2 {
			chains[6] = ps2CardChainEnd
		}
		for cluster, next := range chains {
			le.PutUint32(logical[2*clusterSize+4*cluster:], next)
		}
		entry := func(directory, index int, mode uint16, length, first uint32, name string, minute byte) {
			record := logical[(allocOffset+directory)*clusterSize+index*ps2CardEntrySize:]
			le.PutUint16(record, mode)
			le.PutUint32(record[4:], length)
			le.PutUint32(record[0x10:], first)
			for _, offset := range []int{0x08, 0x18} {
				copy(record[offset:], []byte{0, 50, minute, 6, 2, 12, 0xea, 0x07})
			}
			copy(record[0x40:], name)
		}
		saveEntries := uint32(3)
		if withFile2 {
			saveEntries = 4
			entry(2, 3, 0x8497, 10, 6, "file2", 15)
			copy(logical[(allocOffset+6)*clusterSize:], "File2 body")
			copy(payload[180:], []byte{1, 0, 0, 0, 12, 2, 6, 15})
		}
		entry(0, 0, 0x8427, 3, 0, ".", 0)
		entry(0, 1, 0xa426, 0, 0, "..", 0)
		entry(0, 2, 0x8427, saveEntries, 2, save, 1)
		entry(2, 0, 0x8427, 0, 0, ".", 1)
		entry(2, 1, 0x8427, 0, 0, "..", 1)
		entry(2, 2, 0x8497, uint32(len(payload)), 4, save, 2)
		copy(logical[dataOffset:], payload[:2*clusterSize])
		copy(logical[(allocOffset+7)*clusterSize:], payload[2*clusterSize:])
		if mutate != nil {
			mutate(logical)
		}
		if !spare {
			return logical
		}
		var image []byte
		for page := 0; page < len(logical); page += 512 {
			image = append(append(image, logical[page:page+512]...), bytes.Repeat([]byte{0xee}, 16)...)
		}
		return image
	}
	source := build(false, true, nil)
	for _, test := range []struct {
		name    string
		args    func(before, after string) []string
		after   []byte
		refusal string
	}{
		{name: "file2 added and File 2 occupied across ECC and raw layouts", after: build(true, false, nil)},
		{name: "save file shorter than its records", after: build(true, true, func(logical []byte) { le.PutUint32(logical[(allocOffset+3)*clusterSize+4:], 3599) }), refusal: "shorter than its 20 preview records"},
		{name: "occupied flag neither 0 nor 1", after: build(true, true, func(logical []byte) { le.PutUint32(logical[dataOffset+2*180:], 2) }), refusal: "slot 3 has occupied flag 2"},
		{name: "occupied record with month 13", after: build(true, true, func(logical []byte) { logical[dataOffset+180+4] = 13 }), refusal: "slot 2 has an out of range date"},
		{name: "wrong magic", after: build(true, true, func(logical []byte) { logical[0] = 'X' }), refusal: "magic"},
		{name: "truncated image", after: build(true, true, nil)[:16*2*528-1], refusal: "size"},
		{name: "FAT loop", after: build(true, true, func(logical []byte) { le.PutUint32(logical[2*clusterSize+4:], 0x80000000) }), refusal: "FAT loop"},
		{name: "file cluster out of range", after: build(true, true, func(logical []byte) { le.PutUint32(logical[(allocOffset+3)*clusterSize+0x10:], 9999) }), refusal: "out-of-range cluster 9999"},
		{name: "chain into free cluster", after: build(true, true, func(logical []byte) { le.PutUint32(logical[2*clusterSize+4*4:], 0x7FFFFFFF) }), refusal: "unallocated"},
		{name: "indirect FAT out of range", after: build(true, true, func(logical []byte) { le.PutUint32(logical[0x50:], 99) }), refusal: "indirect FAT cluster 99"},
		{name: "length beyond chain", after: build(true, true, func(logical []byte) { le.PutUint32(logical[(allocOffset+3)*clusterSize+4:], 5000) }), refusal: "beyond"},
		{name: "after image alone", args: func(_, after string) []string { return []string{"--probe-card-after", after} }, after: source, refusal: "exactly"},
		{name: "write argument", args: func(before, after string) []string {
			return []string{"--probe-card-before", before, "--probe-card-after", after, "--output", after + ".new"}
		}, after: source, refusal: "exactly"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			before, after := filepath.Join(root, "before.ps2"), filepath.Join(root, "after.ps2")
			if os.WriteFile(before, source, 0400) != nil || os.WriteFile(after, test.after, 0400) != nil {
				t.Fatal("write synthetic cards")
			}
			args := []string{"--probe-card-before", before, "--probe-card-after", after}
			if test.args != nil {
				args = test.args(before, after)
			}
			var stdout bytes.Buffer
			err := run(args, &stdout)
			names, _ := os.ReadDir(root)
			if len(names) != 2 {
				t.Fatal("card comparison wrote a file")
			}
			if test.refusal != "" {
				if err == nil || !strings.Contains(err.Error(), test.refusal) || stdout.Len() != 0 {
					t.Fatalf("refusal %q: %v, %d bytes", test.refusal, err, stdout.Len())
				}
				return
			}
			var report CardDirectoryReport
			if err != nil || json.Unmarshal(stdout.Bytes(), &report) != nil {
				t.Fatal(err, stdout.String())
			}
			file2 := CardEntry{Path: "/" + save + "/file2", Kind: "file", Mode: "0x8497", Length: 10, Created: "2026-12-02T06:15:50", Modified: "2026-12-02T06:15:50", FirstCluster: 6, Clusters: 1, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("File2 body")))}
			if len(report.Added) != 1 || report.Added[0] != file2 || len(report.Removed) != 0 || len(report.Changed) != 2 || report.Changed[0].Before.Path != "/"+save || report.Changed[0].Before.Length != 3 || report.Changed[0].After.Length != 4 || report.Changed[1].After.Path != "/"+save+"/"+save {
				t.Fatalf("difference: %+v", report)
			}
			data := report.After.Entries[2]
			data.SHA256 = report.Before.Entries[2].SHA256
			if len(report.Before.Entries) != 3 || report.Before.Entries[2] != data || len(report.After.Entries) != 4 || data.Length != 3700 || data.FirstCluster != 4 || data.Clusters != 4 || data.Created != "2026-12-02T06:02:50" || report.After.Entries[2].SHA256 == data.SHA256 || report.After.Entries[0].Path != "/" || report.After.Entries[0].Clusters != 2 {
				t.Fatalf("listings: %+v", report)
			}
			if b, a := report.Before.Superblock, report.After.Superblock; b.SpareBytesPerPage != 16 || a.SpareBytesPerPage != 0 || b.AllocatedClusters != 8 || a.AllocatedClusters != 9 || a.ClustersPerCard != 16 || a.Version != "1.2.0.0" || report.After.SHA256 != fmt.Sprintf("%x", sha256.Sum256(test.after)) {
				t.Fatalf("superblocks: %+v %+v", b, a)
			}
			// File 20 sits in the chain's last, non-contiguous cluster.
			old, slots, changes := report.Before.SaveSlots, report.After.SaveSlots, report.SaveSlotChanges
			file2Record := append([]byte{1, 0, 0, 0, 12, 2, 6, 15}, make([]byte, 172)...)
			occupied := CardSaveSlot{Slot: 2, Occupied: true, Head: "010000000c02060f", Month: 12, Day: 2, Hour: 6, Minute: 15, SHA256: fmt.Sprintf("%x", sha256.Sum256(file2Record))}
			if report.After.SaveFile != "/"+save+"/"+save || len(old) != 20 || len(slots) != 20 || len(changes) != 20 || old[1].Occupied || old[1].Head != "0000000000000000" || slots[1] != occupied || !old[0].Occupied || old[0] != slots[0] || slots[0].Month != 11 || slots[0].Minute != 0 || !slots[19].Occupied || slots[19].Head != "0100000001010000" || slots[2].Occupied {
				t.Fatalf("save slots: %+v %+v", old, slots)
			}
			if changes[0] != (CardSlotChange{Slot: 1, Status: "unchanged"}) || changes[1] != (CardSlotChange{Slot: 2, Status: "became occupied", OthersIdentical: true}) || changes[19] != (CardSlotChange{Slot: 20, Status: "unchanged"}) {
				t.Fatalf("save slot changes: %+v", changes)
			}
		})
	}
}
