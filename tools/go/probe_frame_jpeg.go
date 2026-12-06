package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"time"
)

const probeLegacyJPEG = "go-image-jpeg-unqualified"
const probeJPEGDeployment = "/var/lib/flatpak/runtime/org.kde.Platform/x86_64/6.10/d0d8f7888350e93c0e6d009d79c5b143f6f6dde09de28ff93a7dc8a14a848c16/files/"

// ProbeJPEGEncoder identifies the codec in a saved profile. It carries no commands or paths.
type ProbeJPEGEncoder struct {
	Preset           string `json:"preset"`
	ExecutableSHA256 string `json:"executable_sha256"`
	LibrarySHA256    string `json:"library_sha256"`
}

var probeLinuxJPEG = ProbeJPEGEncoder{
	Preset:           "libjpeg-turbo-3.1.4.1-linux-amd64-rgb420-islow-v1",
	ExecutableSHA256: "de1adff48542ced283eb494824f7c7e616b7bb39b2272f7aca4244b185c5ca7a",
	LibrarySHA256:    "0421434efe730cbb8fda42085ca8f30f2d57e6c0e7e2421706836c6c4425ebad",
}

// probeCodecOutput caps one output stream of a child process. A write past
// the limit is refused, which makes os/exec close the pipe, and exceeded
// records it even when the child then exits on the broken pipe. When set,
// onExceeded runs at that first refused write, for example to kill the
// child at once.
type probeCodecOutput struct {
	data       []byte
	limit      int
	exceeded   bool
	onExceeded func()
}

// Write caps stdout and diagnostics independently while os/exec drains both pipes.
func (output *probeCodecOutput) Write(p []byte) (int, error) {
	if len(p) > output.limit-len(output.data) {
		if !output.exceeded && output.onExceeded != nil {
			output.onExceeded()
		}
		output.exceeded = true
		return 0, fmt.Errorf("process output exceeds %d bytes", output.limit)
	}
	output.data = append(output.data, p...)
	return len(p), nil
}

// encode compresses one already-selected RGB640 frame for publication or saved replay.
// A nil encoder is the historical Go contract. The Linux preset binds both installed
// artifacts locally, including when verifying a profile received from another machine.
func (encoder *ProbeJPEGEncoder) encode(frame *image.NRGBA, quality int) ([]byte, string, error) {
	if frame == nil || frame.Rect != image.Rect(0, 0, 640, 480) || frame.Stride < 640*4 || len(frame.Pix) < 640*4 || frame.Stride > (len(frame.Pix)-640*4)/479 || (quality != 82 && quality != 75) {
		return nil, "", fmt.Errorf("retained JPEG requires normalized RGB640 and quality 82 or 75")
	}
	for y := range 480 {
		for x := range 640 {
			if frame.Pix[y*frame.Stride+x*4+3] != 255 {
				return nil, "", fmt.Errorf("frame publication requires opaque normalized pixels")
			}
		}
	}
	if encoder == nil {
		var encoded bytes.Buffer
		if err := jpeg.Encode(&encoded, frame, &jpeg.Options{Quality: quality}); err != nil {
			return nil, "", err
		}
		return encoded.Bytes(), probeLegacyJPEG, nil
	}
	if *encoder != probeLinuxJPEG || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return nil, "", fmt.Errorf("unsupported retained JPEG encoder identity or platform")
	}

	// PCSX2 runs inside Flatpak. Its Go controller and offline verifier run on the host.
	inputs := [...]RegistryInput{
		{Path: probeJPEGDeployment + "bin/cjpeg", Size: 90824, SHA256: encoder.ExecutableSHA256},
		{Path: probeJPEGDeployment + "lib/x86_64-linux-gnu/libjpeg.so.62.4.0", Size: 692048, SHA256: encoder.LibrarySHA256},
	}
	var files []*os.File
	for _, input := range inputs {
		file, err := os.Open(input.Path)
		if err != nil {
			return nil, "", fmt.Errorf("open pinned JPEG artifact: %w", err)
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() != input.Size || info.Mode().Perm()&0022 != 0 {
			return nil, "", fmt.Errorf("JPEG artifact differs from its packaged file: %s", input.Path)
		}
		if _, _, _, err := probeFileAuthority(input.Path, info, probeLinuxSystemFile); err != nil {
			return nil, "", fmt.Errorf("JPEG artifact must belong to the system installation: %s", input.Path)
		}
		hash := sha256.New()
		size, err := io.Copy(hash, io.LimitReader(file, input.Size+1))
		if err != nil || size != input.Size || fmt.Sprintf("%x", hash.Sum(nil)) != input.SHA256 {
			return nil, "", fmt.Errorf("JPEG artifact digest mismatch: %s", input.Path)
		}
		files = append(files, file)
	}

	const header = "P6\n640 480\n255\n"
	ppm := make([]byte, len(header)+640*480*3)
	copy(ppm, header)
	for y := range 480 {
		for x := range 640 {
			pixel := y*frame.Stride + x*4
			copy(ppm[len(header)+(y*640+x)*3:], frame.Pix[pixel:pixel+3])
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/proc/self/fd/3", "-quality", strconv.Itoa(quality), "-sample", "2x2", "-dct", "int")
	command.ExtraFiles = files
	command.Env = []string{"LC_ALL=C", "LD_PRELOAD=/proc/self/fd/4"}
	command.Stdin = bytes.NewReader(ppm)
	stdout, stderr := probeCodecOutput{limit: 4 << 20}, probeCodecOutput{limit: 4096}
	command.Stdout, command.Stderr = &stdout, &stderr
	command.WaitDelay = time.Second
	if err := command.Run(); err != nil {
		return nil, "", fmt.Errorf("run pinned JPEG encoder: %w", err)
	}
	// The dynamic loader reports ignored preload requests on stderr, even after a successful exit.
	if len(stderr.data) != 0 || len(stdout.data) < 4 || !bytes.HasPrefix(stdout.data, []byte{0xff, 0xd8}) || !bytes.HasSuffix(stdout.data, []byte{0xff, 0xd9}) {
		return nil, "", fmt.Errorf("pinned JPEG encoder emitted diagnostics or an incomplete JPEG: %.256q", stderr.data)
	}
	return stdout.data, encoder.Preset, nil
}
