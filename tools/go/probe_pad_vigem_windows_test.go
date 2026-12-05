package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestProbeLocalPadTransport checks the in-process pad transport: the token
// binding, the half-close framing, duplicate refusal and unregistering.
func TestProbeLocalPadTransport(t *testing.T) {
	root := t.TempDir()
	device := []byte(`{"backend":"vigem-x360"}`)
	if err := os.WriteFile(filepath.Join(root, "pad-device.json"), device, 0600); err != nil {
		t.Fatal(err)
	}
	exchanges, unregister, err := listenProbeLocalPad(root, fmt.Sprintf("%x", sha256.Sum256(device)))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := listenProbeLocalPad(root, "other"); err == nil {
		t.Fatal("second service registered for one root")
	}
	go func() {
		exchange := <-exchanges
		command, _ := io.ReadAll(exchange.command)
		_, _ = io.WriteString(exchange.reply, "ok "+string(command)+"\n")
		_ = exchange.reply.Close()
	}()
	connection, err := dialProbePad(root, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(connection, "releaseall"); err != nil {
		t.Fatal(err)
	}
	if err := connection.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(connection)
	if err != nil || string(reply) != "ok releaseall\n" || connection.Close() != nil {
		t.Fatalf("framed exchange replied %q: %v", reply, err)
	}
	if err := os.WriteFile(filepath.Join(root, "pad-device.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := dialProbePad(root, 100*time.Millisecond); err == nil {
		t.Fatal("dial reached a service whose device record changed")
	}
	unregister()
	if _, err := dialProbePad(root, 100*time.Millisecond); err == nil || err.Error() != "owned pad unavailable" {
		t.Fatal("unregistered pad still reachable", err)
	}
}
