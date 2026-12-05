package main

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestWindowsPINEPeer(t *testing.T) {
	const childKey = "DOKAPON_TEST_WINDOWS_PINE_CHILD"
	if os.Getenv(childKey) == "1" {
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		listener.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintln(os.Stdout, listener.Addr())
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.Copy(io.Discard, conn); err != nil {
			t.Fatal(err)
		}
		return
	}

	// A saved Linux identity cannot authorize any Windows connection.
	if conn, err := connectProbePINE(ProbeMemoryRuntime{Provenance: "owned_go"}, ProbeProcessRecord{PID: os.Getpid(), Starttime: 1}, "", time.Second); conn != nil || !errors.Is(err, errProbePINEPeer) {
		t.Fatal("accepted a non-Windows identity", err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(executable, "-test.run=^TestWindowsPINEPeer$")
	child.Env = append(os.Environ(), childKey+"=1")
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := child.Wait(); err != nil {
			t.Error(err)
		}
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp4", strings.TrimSpace(line), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	server, err := os.FindProcess(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	// A stale identity (another creation time) refuses before any dial, and
	// a current one dials the PINE port, where this child does not listen:
	// that refuses as a missing or foreign association.
	if program, err := os.ReadFile(executable); err == nil {
		build := fmt.Sprintf("%x", sha256.Sum256(program))
		runtime := ProbeMemoryRuntime{Provenance: "owned_go", Process: child.Process}
		if owned, err := observeProbeProcess(runtime, child.Process.Pid, nil, build); err == nil {
			if conn, err := connectProbePINE(runtime, owned, build, time.Second); conn != nil || err == nil {
				t.Fatal("associated a server that does not listen on the PINE port", err)
			}
			stale := owned
			stale.Windows = new(ProbeWindowsProcess)
			*stale.Windows = *owned.Windows
			stale.Starttime++
			stale.Windows.CreationFILETIME++
			if conn, err := connectProbePINE(runtime, stale, build, time.Second); conn != nil || !errors.Is(err, errProbePINEPeer) {
				t.Fatal("associated a stale identity", err)
			}
		} else {
			t.Logf("live identity unavailable on this host: %v", err)
		}
	}
	peer := &probeWindowsPINEConnection{Conn: conn, process: server}
	defer peer.Close()
	port := uint16(conn.RemoteAddr().(*net.TCPAddr).Port)
	if err := peer.verifyPeer(port); err != nil {
		t.Fatal("established server tuple", err)
	}
	if err := peer.verifyPeer(0); !errors.Is(err, errProbePINEPeer) {
		t.Fatal("accepted foreign port", err)
	}
	client, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Release()
	clientSide := &probeWindowsPINEConnection{Conn: conn, process: client}
	if err := clientSide.verifyPeer(port); !errors.Is(err, errProbePINEPeer) {
		t.Fatal("accepted client PID as the server", err)
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := peer.Close(); err != nil {
		t.Fatal("repeated close", err)
	}
}
