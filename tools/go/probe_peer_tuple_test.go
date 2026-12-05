package main

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// TestProbePINETuple covers the windows.03 association rules on table rows:
// only one established row for the reversed tuple, owned by the server PID,
// passes; missing, ambiguous and foreign rows refuse.
func TestProbePINETuple(t *testing.T) {
	client := netip.MustParseAddrPort("127.0.0.1:50123")
	server := netip.MustParseAddrPort("127.0.0.1:28011")
	const pid = 4100
	owned := probeTCPRow{State: probeTCPEstablished, Local: server, Remote: client, PID: pid}
	clientSide := probeTCPRow{State: probeTCPEstablished, Local: client, Remote: server, PID: 7}
	listener := probeTCPRow{State: 2, Local: server, PID: pid}
	for _, row := range []struct {
		name    string
		rows    []probeTCPRow
		pid     int
		refusal string
	}{
		{"owned server row among others", []probeTCPRow{listener, clientSide, owned}, pid, ""},
		{"missing: only the client side and the listener", []probeTCPRow{listener, clientSide}, pid, "no established row"},
		{"missing: the row is no longer established", []probeTCPRow{{State: 8, Local: server, Remote: client, PID: pid}}, pid, "no established row"},
		{"missing: another client port", []probeTCPRow{{State: probeTCPEstablished, Local: server, Remote: netip.MustParseAddrPort("127.0.0.1:50124"), PID: pid}}, pid, "no established row"},
		{"ambiguous: two rows for the tuple", []probeTCPRow{owned, owned}, pid, "ambiguous"},
		{"ambiguous even when one row is foreign", []probeTCPRow{owned, {State: probeTCPEstablished, Local: server, Remote: client, PID: 9}}, pid, "ambiguous"},
		{"foreign: another process serves the tuple", []probeTCPRow{{State: probeTCPEstablished, Local: server, Remote: client, PID: 9}}, pid, "belongs to pid 9"},
		{"foreign: the client is not the server", []probeTCPRow{owned}, 7, "belongs to pid 4100"},
		{"no owned PID", []probeTCPRow{owned}, 0, "belongs to pid 4100"},
	} {
		err := matchProbePINETuple(row.rows, client, server, row.pid)
		switch {
		case row.refusal == "" && err != nil:
			t.Error(row.name, err)
		case row.refusal != "" && (!errors.Is(err, errProbePINEPeer) || !strings.Contains(err.Error(), row.refusal)):
			t.Error(row.name, "refusal", err)
		}
	}
}
