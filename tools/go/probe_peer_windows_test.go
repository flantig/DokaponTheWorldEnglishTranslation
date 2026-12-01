package main

import (
	"bufio"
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
