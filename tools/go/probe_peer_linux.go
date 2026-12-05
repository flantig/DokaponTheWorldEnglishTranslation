package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// matchesProbeUnixPeer checks the PID chosen by the caller and the current UID.
// A descriptor access failure and unavailable credentials have distinct
// receipt outcomes. The credentials are read through the connection's own
// descriptor (SyscallConn), never a File() duplicate: os.File.Fd puts the
// shared open file into blocking mode, after which the connection's read
// deadline no longer fires and a stalled PINE reply blocks without limit.
func matchesProbeUnixPeer(connection *net.UnixConn, pid int) (bool, error) {
	raw, err := connection.SyscallConn()
	if err != nil {
		return false, err
	}
	var credentials *syscall.Ucred
	var credentialsErr error
	if err := raw.Control(func(descriptor uintptr) {
		credentials, credentialsErr = syscall.GetsockoptUcred(int(descriptor), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return false, err
	}
	return credentialsErr == nil && int(credentials.Pid) == pid && credentials.Uid == uint32(os.Getuid()), nil
}

// connectProbePINE owns Unix endpoint selection and peer credentials for all
// existing PINE callers. Synthetic fixtures never gain native peer assurance.
func connectProbePINE(runtime ProbeMemoryRuntime, owned ProbeProcessRecord, build string, timeout time.Duration) (net.Conn, error) {
	path := filepath.Join(runtime.Root, "peer.sock")
	if runtime.Provenance == "live" {
		path = filepath.Join("/proc", strconv.Itoa(owned.PID), "root/run/user/1000/pcsx2.sock")
	} else if runtime.Provenance != "synthetic_peer" && owned.PINESocket != "" {
		path = filepath.Join("/proc", strconv.Itoa(owned.PID), "root", strings.TrimPrefix(owned.PINESocket, "/"))
	}
	connection, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		return nil, err
	}
	if runtime.Provenance != "synthetic_peer" {
		matches, err := matchesProbeUnixPeer(connection.(*net.UnixConn), owned.PID)
		if err != nil {
			connection.Close()
			return nil, err
		}
		if !matches {
			connection.Close()
			return nil, errProbePINEPeer
		}
	}
	return connection, nil
}
