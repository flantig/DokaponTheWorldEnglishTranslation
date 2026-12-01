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
// Descriptor duplication failures and unavailable credentials have distinct receipt outcomes.
func matchesProbeUnixPeer(connection *net.UnixConn, pid int) (bool, error) {
	peer, err := connection.File()
	if err != nil {
		return false, err
	}
	defer peer.Close()
	credentials, err := syscall.GetsockoptUcred(int(peer.Fd()), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	return err == nil && int(credentials.Pid) == pid && credentials.Uid == uint32(os.Getuid()), nil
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
