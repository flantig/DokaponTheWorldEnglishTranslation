package main

import (
	"fmt"
	"net/netip"
)

// probeTCPEstablished is MIB_TCP_STATE_ESTAB in the Windows TCP table.
const probeTCPEstablished = 5

// probeTCPRow is one MIB_TCPROW_OWNER_PID row of the Windows TCP table: its
// state, its local and remote IPv4 endpoints and its owning PID. The rows are
// read on Windows; the matching rule below is plain data, so it is tested on
// every platform.
type probeTCPRow struct {
	State         uint32
	Local, Remote netip.AddrPort
	PID           uint32
}

// matchProbePINETuple associates a PINE client connection with its server
// process. The server side of the connection is the row whose local end is
// the client's remote end and whose remote end is the client's local end (the
// reversed tuple). Exactly one established row, owned by pid, passes. No row
// (missing), several rows (ambiguous) or another owner (foreign) refuse. A
// stale owner is refused before and after this check by the process identity.
func matchProbePINETuple(rows []probeTCPRow, client, server netip.AddrPort, pid int) error {
	var owners []uint32
	for _, row := range rows {
		if row.State == probeTCPEstablished && row.Local == server && row.Remote == client {
			owners = append(owners, row.PID)
		}
	}
	switch {
	case len(owners) == 0:
		return fmt.Errorf("%w: no established row for the reversed loopback tuple", errProbePINEPeer)
	case len(owners) > 1:
		return fmt.Errorf("%w: established loopback tuple is ambiguous (%d rows)", errProbePINEPeer, len(owners))
	case pid < 1 || owners[0] != uint32(pid):
		return fmt.Errorf("%w: established loopback tuple belongs to pid %d", errProbePINEPeer, owners[0])
	}
	return nil
}
