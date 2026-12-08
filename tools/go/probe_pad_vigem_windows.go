package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// On Windows only the ViGEm pad exists; the Linux pad backends refuse.
const probePadUnavailable = probePadLinuxOnly

// serveProbePad runs the vigem-x360 service with the pinned ViGEmClient.dll
// and refuses every other backend, reporting both startup and completion so
// lifecycle cleanup finishes normally.
func serveProbePad(ctx context.Context, spec ProbePadSpec, ready chan<- error, done chan<- error, removed *ProbeArtifactClaim) {
	if spec.Backend == probeViGEmBackend {
		system, err := openProbeViGEm(spec.ViGEmClient)
		if err == nil {
			defer system.close()
			serveProbeVirtualPad(ctx, spec, system, listenProbeLocalPad, ready, done, removed)
			return
		}
		reportProbePadRefusal(spec, err, ready, done, removed)
		return
	}
	reportProbePadRefusal(spec, errors.New(probePadUnavailable), ready, done, removed)
}

// probeLocalPads is the Windows pad transport: one registered service per
// run root, reachable only from this process. The registration is bound to
// the SHA-256 of the pad-device.json the service published. This is
// in-process assurance (only this controller's code can reach the map), not
// peer authentication.
var probeLocalPads struct {
	sync.Mutex
	served map[string]probeLocalPad
}

type probeLocalPad struct {
	token     string
	exchanges chan probePadExchange
}

// listenProbeLocalPad registers the service of root; a second service for
// the same root refuses.
func listenProbeLocalPad(root, token string) (<-chan probePadExchange, func(), error) {
	probeLocalPads.Lock()
	defer probeLocalPads.Unlock()
	if _, taken := probeLocalPads.served[root]; taken {
		return nil, nil, fmt.Errorf("owned pad is already served for this root")
	}
	if probeLocalPads.served == nil {
		probeLocalPads.served = map[string]probeLocalPad{}
	}
	pad := probeLocalPad{token: token, exchanges: make(chan probePadExchange)}
	probeLocalPads.served[root] = pad
	return pad.exchanges, func() {
		probeLocalPads.Lock()
		defer probeLocalPads.Unlock()
		delete(probeLocalPads.served, root)
	}, nil
}

// dialProbePad reaches the registered service of root, provided its
// pad-device.json still hashes to the registration token, and hands it one
// exchange of two pipes within timeout.
func dialProbePad(root string, timeout time.Duration) (probePadConn, error) {
	probeLocalPads.Lock()
	pad, ok := probeLocalPads.served[root]
	probeLocalPads.Unlock()
	if !ok {
		return nil, errors.New("owned pad unavailable")
	}
	device, err := readInput(filepath.Join(root, "pad-device.json"), 1<<20)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(device)) != pad.token {
		return nil, errors.New("owned pad unavailable: its device record differs")
	}
	clientCommand, serviceCommand := net.Pipe()
	serviceReply, clientReply := net.Pipe()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case pad.exchanges <- probePadExchange{command: serviceCommand, reply: serviceReply}:
		return &probeLocalPadConn{command: clientCommand, reply: clientReply}, nil
	case <-timer.C:
		for _, end := range []net.Conn{clientCommand, serviceCommand, serviceReply, clientReply} {
			_ = end.Close()
		}
		return nil, errors.New("owned pad unavailable: the service did not accept")
	}
}

// probeLocalPadConn is the client end: the command pipe is closed to
// submit (the half-close of the Linux socket), the reply pipe is read to
// EOF, and deadlines apply to both.
type probeLocalPadConn struct {
	command, reply net.Conn
}

func (c *probeLocalPadConn) Write(data []byte) (int, error) { return c.command.Write(data) }
func (c *probeLocalPadConn) Read(data []byte) (int, error)  { return c.reply.Read(data) }
func (c *probeLocalPadConn) CloseWrite() error              { return c.command.Close() }
func (c *probeLocalPadConn) Close() error {
	return errors.Join(c.command.Close(), c.reply.Close())
}
func (c *probeLocalPadConn) SetDeadline(deadline time.Time) error {
	return errors.Join(c.command.SetDeadline(deadline), c.reply.SetDeadline(deadline))
}

// probeViGEmNone is VIGEM_ERROR_NONE.
const probeViGEmNone = 0x20000000

// probeViGEm is the ViGEmClient.dll system. The DLL file stays open without
// write or delete sharing from its hash check until it is unloaded, so the
// loaded image is the hashed one. Calls follow the public C API; an
// XUSB_REPORT (12 bytes) is passed by pointer, as the x64 ABI passes it.
type probeViGEm struct {
	pin            *os.File
	module         windows.Handle
	procs          map[string]uintptr
	client, target uintptr
}

var (
	probeXInputGetState = windows.NewLazySystemDLL("xinput1_4.dll").NewProc("XInputGetState")
	probeJoyGetNumDevs  = windows.NewLazySystemDLL("winmm.dll").NewProc("joyGetNumDevs")
	probeJoyGetPosEx    = windows.NewLazySystemDLL("winmm.dll").NewProc("joyGetPosEx")
)

// openProbeViGEm hash-checks and loads the pinned client DLL. Dependencies
// load only from the DLL's own folder and System32.
func openProbeViGEm(input RegistryInput) (*probeViGEm, error) {
	// The XUSB_REPORT-by-pointer call form is the x64 ABI; nothing else is qualified.
	if runtime.GOARCH != "amd64" {
		return nil, fmt.Errorf("the ViGEm client is qualified only on Windows amd64")
	}
	if !filepath.IsAbs(input.Path) || input.Size < 1 || len(input.SHA256) != 64 {
		return nil, fmt.Errorf("ViGEm client DLL pin is invalid")
	}
	name, err := windows.UTF16PtrFromString(input.Path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("ViGEm client DLL unavailable: %w", err)
	}
	pin := os.NewFile(uintptr(handle), input.Path)
	hash := sha256.New()
	count, err := io.Copy(hash, io.LimitReader(pin, input.Size+1))
	if err != nil || count != input.Size || fmt.Sprintf("%x", hash.Sum(nil)) != input.SHA256 {
		pin.Close()
		return nil, fmt.Errorf("ViGEm client DLL differs from its pin")
	}
	module, err := windows.LoadLibraryEx(input.Path, 0, windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		pin.Close()
		return nil, fmt.Errorf("ViGEm client DLL load failed: %w", err)
	}
	system := &probeViGEm{pin: pin, module: module, procs: map[string]uintptr{}}
	for _, proc := range []string{"vigem_alloc", "vigem_connect", "vigem_disconnect", "vigem_free", "vigem_target_x360_alloc", "vigem_target_add", "vigem_target_remove", "vigem_target_free", "vigem_target_x360_update", "vigem_target_x360_get_user_index"} {
		address, err := windows.GetProcAddress(module, proc)
		if err != nil {
			system.close()
			return nil, fmt.Errorf("ViGEm client DLL lacks %s", proc)
		}
		system.procs[proc] = address
	}
	return system, nil
}

func (v *probeViGEm) close() {
	_ = windows.FreeLibrary(v.module)
	_ = v.pin.Close()
}

// call runs one client export and returns its result register.
// uintptrescapes keeps any pointer converted to uintptr in the call
// expression on the heap and alive until the call returns.
//
//go:uintptrescapes
func (v *probeViGEm) call(proc string, args ...uintptr) uintptr {
	result, _, _ := syscall.SyscallN(v.procs[proc], args...)
	return result
}

// check turns a VIGEM_ERROR into an error. Like call, it keeps pointer
// arguments converted in its call expression alive.
//
//go:uintptrescapes
func (v *probeViGEm) check(proc string, args ...uintptr) error {
	if code := uint32(v.call(proc, args...)); code != probeViGEmNone {
		return fmt.Errorf("%s: VIGEM_ERROR 0x%08x", proc, code)
	}
	return nil
}

// busVersion reads the four-part file version of the installed ViGEmBus
// driver from the numeric VS_FIXEDFILEINFO fields, the ones PowerShell prints
// with VersionInfo.FileVersionRaw.ToString() (not the free-text FileVersion
// string). The ViGEmBus 1.22.0 release setup installs driver 1.21.442.0.
func (v *probeViGEm) busVersion() (string, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	path := filepath.Join(system, "drivers", "ViGEmBus.sys")
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil {
		return "", err
	}
	block := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&block[0])); err != nil {
		return "", err
	}
	var fixed *windows.VS_FIXEDFILEINFO
	var length uint32
	if err := windows.VerQueryValue(unsafe.Pointer(&block[0]), `\`, unsafe.Pointer(&fixed), &length); err != nil || fixed == nil {
		return "", fmt.Errorf("ViGEmBus version unavailable: %v", err)
	}
	return fmt.Sprintf("%d.%d.%d.%d", fixed.FileVersionMS>>16, fixed.FileVersionMS&0xffff, fixed.FileVersionLS>>16, fixed.FileVersionLS&0xffff), nil
}

// controllers lists the connected XInput user indices and counts the
// connected WinMM joysticks, which include XInput and other HID pads.
func (v *probeViGEm) controllers() ([]int, int, error) {
	var xinput []int
	for index := range 4 {
		var state [16]byte // XINPUT_STATE
		switch code, _, _ := probeXInputGetState.Call(uintptr(index), uintptr(unsafe.Pointer(&state))); code {
		case 0:
			xinput = append(xinput, index)
		case uintptr(windows.ERROR_DEVICE_NOT_CONNECTED):
		default:
			return nil, 0, fmt.Errorf("XInputGetState(%d) failed: %d", index, code)
		}
	}
	devices, _, _ := probeJoyGetNumDevs.Call()
	joysticks := 0
	for id := range devices {
		info := [13]uint32{52, 0xff} // JOYINFOEX with JOY_RETURNALL
		if code, _, _ := probeJoyGetPosEx.Call(id, uintptr(unsafe.Pointer(&info))); code == 0 {
			joysticks++
		}
	}
	return xinput, joysticks, nil
}

// processes lists the image names of every running process.
func (v *probeViGEm) processes() ([]string, error) {
	entries, err := listProbeProcessImages()
	if err != nil {
		return nil, err
	}
	images := make([]string, 0, len(entries))
	for _, entry := range entries {
		images = append(images, windows.UTF16ToString(entry.ExeFile[:]))
	}
	return images, nil
}

func (v *probeViGEm) connect() error {
	if v.client = v.call("vigem_alloc"); v.client == 0 {
		return fmt.Errorf("vigem_alloc failed")
	}
	if err := v.check("vigem_connect", v.client); err != nil {
		v.call("vigem_free", v.client)
		v.client = 0
		return err
	}
	return nil
}

// addX360 plugs in the target and waits up to 1 s for its XInput user
// index; a target without one is removed again.
func (v *probeViGEm) addX360() (int, error) {
	if v.target = v.call("vigem_target_x360_alloc"); v.target == 0 {
		return -1, fmt.Errorf("vigem_target_x360_alloc failed")
	}
	if err := v.check("vigem_target_add", v.client, v.target); err != nil {
		v.call("vigem_target_free", v.target)
		v.target = 0
		return -1, err
	}
	var index uint32
	err := v.check("vigem_target_x360_get_user_index", v.client, v.target, uintptr(unsafe.Pointer(&index)))
	for deadline := time.Now().Add(time.Second); err != nil && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
		err = v.check("vigem_target_x360_get_user_index", v.client, v.target, uintptr(unsafe.Pointer(&index)))
	}
	if err != nil {
		return -1, errors.Join(err, v.remove())
	}
	return int(index), nil
}

func (v *probeViGEm) update(report probeXUSBReport) error {
	if v.target == 0 {
		return fmt.Errorf("virtual pad target is not plugged in")
	}
	return v.check("vigem_target_x360_update", v.client, v.target, uintptr(unsafe.Pointer(&report)))
}

func (v *probeViGEm) remove() error {
	if v.target == 0 {
		return nil
	}
	err := v.check("vigem_target_remove", v.client, v.target)
	v.call("vigem_target_free", v.target)
	v.target = 0
	return err
}

func (v *probeViGEm) disconnect() error {
	if v.client != 0 {
		v.call("vigem_disconnect", v.client)
		v.call("vigem_free", v.client)
		v.client = 0
	}
	return nil
}
