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
}

type CardChange struct {
	Before CardEntry `json:"before"`
	After  CardEntry `json:"after"`
}

// CardDirectoryReport compares two card images by path. Changed ignores a
// moved first cluster with otherwise identical metadata and content.
type CardDirectoryReport struct {
	Before  CardImage    `json:"before"`
	After   CardImage    `json:"after"`
	Added   []CardEntry  `json:"added"`
	Removed []CardEntry  `json:"removed"`
	Changed []CardChange `json:"changed"`
}
