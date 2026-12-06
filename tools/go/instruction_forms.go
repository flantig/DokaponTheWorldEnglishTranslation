package main

// instructionAddressForm is shared by GP-address and general operand indexes.
// It is a finite R5900 address-form table, not a complete instruction decoder.
type instructionAddressForm struct {
	Kind       string
	ValueBank  string
	PreserveRT bool
	Width      int
	Merge      bool
}

var instructionAddressForms = map[uint32]instructionAddressForm{
	0x09: {Kind: "constructed_address", ValueBank: "GPR"},
	0x1a: {Kind: "load", ValueBank: "GPR", PreserveRT: true, Width: 8, Merge: true},
	0x1b: {Kind: "load", ValueBank: "GPR", PreserveRT: true, Width: 8, Merge: true},
	0x1e: {Kind: "load", ValueBank: "GPR", Width: 16},
	0x20: {Kind: "load", ValueBank: "GPR", Width: 1},
	0x21: {Kind: "load", ValueBank: "GPR", Width: 2},
	0x22: {Kind: "load", ValueBank: "GPR", PreserveRT: true, Width: 4, Merge: true},
	0x23: {Kind: "load", ValueBank: "GPR", Width: 4},
	0x24: {Kind: "load", ValueBank: "GPR", Width: 1},
	0x25: {Kind: "load", ValueBank: "GPR", Width: 2},
	0x26: {Kind: "load", ValueBank: "GPR", PreserveRT: true, Width: 4, Merge: true},
	0x27: {Kind: "load", ValueBank: "GPR", Width: 4},
	0x31: {Kind: "load", ValueBank: "FPR", Width: 4},
	0x36: {Kind: "load", ValueBank: "COP2_vector", Width: 16},
	0x37: {Kind: "load", ValueBank: "GPR", Width: 8},
	0x1f: {Kind: "store", ValueBank: "GPR", Width: 16},
	0x28: {Kind: "store", ValueBank: "GPR", Width: 1},
	0x29: {Kind: "store", ValueBank: "GPR", Width: 2},
	0x2a: {Kind: "store", ValueBank: "GPR", Width: 4, Merge: true},
	0x2b: {Kind: "store", ValueBank: "GPR", Width: 4},
	0x2c: {Kind: "store", ValueBank: "GPR", Width: 8, Merge: true},
	0x2d: {Kind: "store", ValueBank: "GPR", Width: 8, Merge: true},
	0x2e: {Kind: "store", ValueBank: "GPR", Width: 4, Merge: true},
	0x39: {Kind: "store", ValueBank: "FPR", Width: 4},
	0x3e: {Kind: "store", ValueBank: "COP2_vector", Width: 16},
	0x3f: {Kind: "store", ValueBank: "GPR", Width: 8},
	0x2f: {Kind: "cache", ValueBank: "non_register_field"},
	0x33: {Kind: "prefetch", ValueBank: "non_register_field"},
}

// cop1SingleOperations are the function codes of the R5900 COP1 S format:
// ADD, SUB, MUL, DIV, SQRT, ABS, MOV, NEG, RSQRT, the accumulator forms
// ADDA, SUBA, MULA, MADD, MSUB, MADDA and MSUBA, CVT.W, MAX, MIN and the
// compares C.F, C.EQ, C.LT and C.LE. None reads or writes a GPR.
var cop1SingleOperations = []uint32{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x16, 0x18, 0x19, 0x1a, 0x1c, 0x1d, 0x1e, 0x1f, 0x24, 0x28, 0x29, 0x30, 0x32, 0x34, 0x36}
