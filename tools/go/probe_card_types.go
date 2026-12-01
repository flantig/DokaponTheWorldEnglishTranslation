package main

// PS2 memory card filesystem constants, from the documented card layout
// (the format mymc and PCSX2 implement), not inferred from any save diff.
const (
	ps2CardMagic       = "Sony PS2 Memory Card Format "
	ps2CardEntrySize   = 512
	ps2CardChainEnd    = 0xFFFFFFFF
	ps2CardAllocated   = 0x80000000
	ps2CardModeFile    = 0x0010
	ps2CardModeDir     = 0x0020
	ps2CardModeExists  = 0x8000
	ps2CardIndirectMax = 32
)

// CardSuperblock is the geometry a card image declares about itself.
// Cluster fields other than ClustersPerCard are relative to AllocOffset.
type CardSuperblock struct {
	Version           string `json:"version"`
	PageLen           int    `json:"page_len"`
	PagesPerCluster   int    `json:"pages_per_cluster"`
	PagesPerBlock     int    `json:"pages_per_block"`
	ClustersPerCard   int    `json:"clusters_per_card"`
	AllocOffset       int    `json:"alloc_offset"`
	AllocEnd          int    `json:"alloc_end"`
	RootDirCluster    int    `json:"rootdir_cluster"`
	CardType          int    `json:"card_type"`
	CardFlags         int    `json:"card_flags"`
	SpareBytesPerPage int    `json:"spare_bytes_per_page"`
	AllocatedClusters int    `json:"allocated_clusters"`
}

// CardEntry is one live directory or file. Timestamps are the card's own
// fields printed without a zone; PS2 software conventionally stores JST.
// SHA256 covers exactly Length bytes of a file and is empty for directories,
// whose Length counts directory entries.
type CardEntry struct {
	Path         string `json:"path"`
	Kind         string `json:"kind"`
	Mode         string `json:"mode"`
	Length       int    `json:"length"`
	Created      string `json:"created"`
	Modified     string `json:"modified"`
	FirstCluster int64  `json:"first_cluster"`
	Clusters     int    `json:"clusters"`
	SHA256       string `json:"sha256,omitempty"`
}

type CardImage struct {
	Path       string         `json:"path"`
	Size       int            `json:"size"`
	SHA256     string         `json:"sha256"`
	Superblock CardSuperblock `json:"superblock"`
	Entries    []CardEntry    `json:"entries"`
	SaveFile   string         `json:"save_file,omitempty"`
	SaveSlots  []CardSaveSlot `json:"save_slots,omitempty"`
}

type CardChange struct {
	Before CardEntry `json:"before"`
	After  CardEntry `json:"after"`
}

// CardDirectoryReport compares two card images by path. Changed ignores a
// moved first cluster with otherwise identical metadata and content.
// SaveSlotChanges is present only when both images hold the same recipe file.
type CardDirectoryReport struct {
	Before          CardImage        `json:"before"`
	After           CardImage        `json:"after"`
	Added           []CardEntry      `json:"added"`
	Removed         []CardEntry      `json:"removed"`
	Changed         []CardChange     `json:"changed"`
	SaveSlotChanges []CardSlotChange `json:"save_slot_changes,omitempty"`
}

// CardSaveRecipe locates the per-file preview records at the start of one
// game's save data file. Offsets are within a record.
type CardSaveRecipe struct {
	Slots        int
	RecordSize   int
	FlagOffset   int
	MonthOffset  int
	DayOffset    int
	HourOffset   int
	MinuteOffset int
}

// cardSaveRecipes is keyed by the save data file's card path.
//
// Dokapon the World (SLPM-65750): layout derived empirically on 2026-12-01
// from four card images (source, X178r, X178s, X178t) and not confirmed
// against the game's save routine. The occupied flag and timestamp fields are
// the only fields interpreted. Slots is the number of 180-byte records that
// fit before the first non-record data, which starts at byte 3600 in all four
// images; the save menu's own row limit was not found in the repository.
var cardSaveRecipes = map[string]CardSaveRecipe{
	"/BISLPM-65750DOKAPON/BISLPM-65750DOKAPON": {Slots: 20, RecordSize: 180, FlagOffset: 0, MonthOffset: 4, DayOffset: 5, HourOffset: 6, MinuteOffset: 7},
}

// CardSaveSlot is one preview record; Slot N is the game's "File N". Head is
// the record's first 8 bytes in hex and SHA256 covers the whole record. Date
// fields are the raw bytes and are validated only on an occupied record.
type CardSaveSlot struct {
	Slot     int    `json:"slot"`
	Occupied bool   `json:"occupied"`
	Head     string `json:"head_hex"`
	Month    int    `json:"month"`
	Day      int    `json:"day"`
	Hour     int    `json:"hour"`
	Minute   int    `json:"minute"`
	SHA256   string `json:"sha256"`
}

// CardSlotChange classifies one slot from before to after: "unchanged" (record
// byte-identical), "became occupied", "became empty" or "changed".
// OthersIdentical is true when every other slot's record is byte-identical.
type CardSlotChange struct {
	Slot            int    `json:"slot"`
	Status          string `json:"status"`
	OthersIdentical bool   `json:"others_identical"`
}
