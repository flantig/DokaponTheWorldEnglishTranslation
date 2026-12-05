package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"
)

// probeWindowsPINEConnection retains the identity-checked process handle for the
// entire TCP transaction. Closing a connection releases only that local handle.
type probeWindowsPINEConnection struct {
	net.Conn
	process  *os.Process
	once     sync.Once
	closeErr error
}

// Windows GUIDE has no qualified Unix-domain peer provider.
func matchesProbeUnixPeer(*net.UnixConn, int) (bool, error) {
	return false, nil
}

func (connection *probeWindowsPINEConnection) Close() error {
	connection.once.Do(func() {
		connection.closeErr = errors.Join(connection.Conn.Close(), connection.process.Release())
	})
	return connection.closeErr
}

// connectProbePINE implements the owner-approved trusted-host Windows contract.
// It associates the reversed established loopback four-tuple with the exact
// native PID and brackets acquisition with handle/creation/image checks. TCP
// ownership tables are association evidence, never Unix peer authentication.
func connectProbePINE(runtime ProbeMemoryRuntime, owned ProbeProcessRecord, build string, timeout time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(timeout)
	if owned.Windows == nil || owned.Windows.PINEPort != probePINEPort || owned.Windows.Assurance != probeWindowsProcessAssurance || runtime.Provenance != "owned_go" {
		return nil, fmt.Errorf("%w: Windows PINE requires its owned native process and source-selected slot", errProbePINEPeer)
	}
	process, err := os.FindProcess(owned.PID)
	if err != nil {
		return nil, fmt.Errorf("%w: Windows process handle unavailable: %v", errProbePINEPeer, err)
	}
	runtime.Process = process
	if _, err := observeProbeProcess(runtime, owned.PID, &owned, build); err != nil {
		process.Release()
		return nil, fmt.Errorf("%w: %v", errProbePINEPeer, err)
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		process.Release()
		return nil, fmt.Errorf("Windows PINE identity acquisition exceeded its deadline")
	}
	connection, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(owned.Windows.PINEPort))), remaining)
	if err != nil {
		process.Release()
		return nil, err
	}
	result := &probeWindowsPINEConnection{Conn: connection, process: process}
	if err := result.verifyPeer(owned.Windows.PINEPort); err != nil {
		result.Close()
		return nil, err
	}
	if _, err := observeProbeProcess(runtime, owned.PID, &owned, build); err != nil {
		result.Close()
		return nil, fmt.Errorf("%w: %v", errProbePINEPeer, err)
	}
	if time.Now().After(deadline) {
		result.Close()
		return nil, fmt.Errorf("Windows PINE association exceeded its deadline")
	}
	return result, nil
}

// verifyPeer checks the server side of this established TCP connection against
// the expected process. The Windows TCP table is a snapshot of local associations.
func (connection *probeWindowsPINEConnection) verifyPeer(port uint16) error {
	local, localOK := connection.LocalAddr().(*net.TCPAddr)
	remote, remoteOK := connection.RemoteAddr().(*net.TCPAddr)
	if !localOK || !remoteOK || !local.IP.IsLoopback() || !remote.IP.IsLoopback() || local.IP.To4() == nil || remote.IP.To4() == nil || remote.Port != int(port) {
		return fmt.Errorf("%w: Windows PINE is not the owned IPv4 loopback connection", errProbePINEPeer)
	}
	rows, err := readProbeTCPTable(probeTCPAll)
	if err != nil {
		return fmt.Errorf("%w: TCP association snapshot unavailable: %v", errProbePINEPeer, err)
	}
	unmapped := func(endpoint netip.AddrPort) netip.AddrPort {
		return netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())
	}
	return matchProbePINETuple(rows, unmapped(local.AddrPort()), unmapped(remote.AddrPort()), connection.process.Pid)
}
