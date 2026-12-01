package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var probeWindowsTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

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
	if err := probeWindowsTCPTable.Find(); err != nil {
		return fmt.Errorf("%w: TCP association API unavailable: %v", errProbePINEPeer, err)
	}
	var size uint32
	// AF_INET2 and TCP_TABLE_OWNER_PID_ALL5 select the documented DWORD table.
	status, _, _ := probeWindowsTCPTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, 2, 5, 0)
	if syscall.Errno(status) != windows.ERROR_INSUFFICIENT_BUFFER || size < 4 || size > 1<<20 {
		return fmt.Errorf("%w: TCP association table size unavailable", errProbePINEPeer)
	}
	buffer := make([]byte, size)
	status, _, _ = probeWindowsTCPTable.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)), 0, 2, 5, 0)
	if status != 0 || size > uint32(len(buffer)) || size < 4 {
		return fmt.Errorf("%w: TCP association snapshot unavailable", errProbePINEPeer)
	}
	rows := binary.LittleEndian.Uint32(buffer[:4])
	if rows > (size-4)/24 {
		return fmt.Errorf("%w: TCP association snapshot is malformed", errProbePINEPeer)
	}
	matches, foreign := 0, false
	for index := uint32(0); index < rows; index++ {
		row := buffer[4+24*index : 4+24*(index+1)]
		if binary.LittleEndian.Uint32(row[:4]) != 5 || !net.IP(row[4:8]).Equal(remote.IP) || int(binary.BigEndian.Uint16(row[8:10])) != remote.Port || !net.IP(row[12:16]).Equal(local.IP) || int(binary.BigEndian.Uint16(row[16:18])) != local.Port {
			continue
		}
		matches++
		foreign = foreign || binary.LittleEndian.Uint32(row[20:24]) != uint32(connection.process.Pid)
	}
	if matches != 1 || foreign {
		return fmt.Errorf("%w: established loopback tuple is ambiguous or belongs to another process", errProbePINEPeer)
	}
	return nil
}
