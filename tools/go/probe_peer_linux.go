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
		peer, err := connection.(*net.UnixConn).File()
		if err != nil {
			connection.Close()
			return nil, err
		}
		credentials, credentialErr := syscall.GetsockoptUcred(int(peer.Fd()), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		peer.Close()
		if credentialErr != nil || int(credentials.Pid) != owned.PID || credentials.Uid != uint32(os.Getuid()) {
			connection.Close()
			return nil, errProbePINEPeer
		}
	}
	return connection, nil
}
