package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
)

var errProbePINEPeer = errors.New("probe socket peer is not the exact owned process")

// readProbeMemory separates admitted planning, bounded acquisition and finite
// decoding. A saved transcript or synthetic peer never acquires live provenance.
// Reads are sequential observations, not an atomic UI snapshot or hook ABI proof.
func readProbeMemory(raw, runtimeRaw []byte) (ProbeMemoryReport, error) {
	var report ProbeMemoryReport
	if len(raw) == 0 || len(raw) > 4<<20 {
		return report, fmt.Errorf("probe memory bundle exceeds its 4MiB input bound")
	}
	if err := checkJSON(checkedJSON{raw: raw, allObjects: true, text: true}); err != nil {
		return report, err
	}
	var plan ProbeMemoryBundle
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&plan); err != nil {
		return report, err
	}
	if plan.Version != 1 || plan.SourceSHA256 != "5439db31097c19d3b92969d5403c2c19dc3518cea4ed4c075df1a3830b8ef56f" {
		return report, fmt.Errorf("unsupported probe memory version or source")
	}
	consumer := probeRecordsCurrent
	if len(runtimeRaw) == 0 {
		consumer = probeRecordsSaved
	}
	admission, err := admitProbeRecords(plan.Admission, consumer)
	if err != nil {
		return report, fmt.Errorf("probe memory admission: %w", err)
	}
	// Optional for older callers; a diagnostic plan always binds its image so a
	// plan built for another image is refused before any packet is sent.
	if plan.ImageSHA256 != "" && plan.ImageSHA256 != admission.ISOSHA256 {
		return report, fmt.Errorf("probe memory plan image differs from the session image")
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(plan.BuildSHA256) {
		return report, fmt.Errorf("probe memory requires an exact executable build hash")
	}
	if len(plan.Requests) < 1 || len(plan.Requests) > 512 || len(plan.Decoders) < 1 || len(plan.Decoders) > 128 {
		return report, fmt.Errorf("probe memory requires 1..512 reads and 1..128 decoders")
	}
	requests := map[string]ProbeMemoryRequest{}
	for _, request := range plan.Requests {
		if request.ID == "" || len(request.ID) > 128 || requests[request.ID].ID != "" || request.Opcode == nil || request.Address == nil {
			return report, fmt.Errorf("probe memory requests require distinct IDs, opcode and address")
		}
		if *request.Opcode > 3 {
			return report, fmt.Errorf("probe memory permits only read opcodes0..3")
		}
		width := uint32(1) << *request.Opcode
		if *request.Address > 0x2000000-width {
			return report, fmt.Errorf("probe memory address outside EE RAM")
		}
		requests[request.ID] = request
	}
	for id := range plan.WordGuards {
		request, ok := requests[id]
		if !ok || *request.Opcode != 2 {
			return report, fmt.Errorf("probe word guards require declared u32 reads")
		}
	}
	if len(plan.WordGuards) > 0 && strings.TrimSpace(plan.DiagnosticVersion) == "" {
		return report, fmt.Errorf("diagnostic word guards require an explicit version")
	}
	decoderIDs := map[string]bool{}
	for _, decoder := range plan.Decoders {
		if decoder.ID == "" || len(decoder.ID) > 128 || decoderIDs[decoder.ID] || len(decoder.Requests) == 0 || len(decoder.Requests) > 512 {
			return report, fmt.Errorf("probe decoders require distinct IDs and declared reads")
		}
		decoderIDs[decoder.ID] = true
		if !slices.Contains([]string{"scalar", "frame_tags", "fixed", "stream", "player", "cursor", "texture", "char"}, decoder.Kind) {
			return report, fmt.Errorf("unsupported probe memory decoder %q", decoder.Kind)
		}
		for _, id := range decoder.Requests {
			if requests[id].ID == "" {
				return report, fmt.Errorf("probe decoder names an undeclared read")
			}
		}
	}
	report = ProbeMemoryReport{Version: 1, BundleSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), SourceSHA256: plan.SourceSHA256, BuildSHA256: plan.BuildSHA256, Session: admission.Session, Epoch: admission.Epoch, ISOSHA256: admission.ISOSHA256, Provenance: "saved", SessionEvidenceSHA256: fmt.Sprintf("%x", sha256.Sum256(plan.Admission)), Observations: []ProbeMemoryObservation{}, Decoded: []ProbeMemoryDecoded{}, DiagnosticVersion: plan.DiagnosticVersion, ImageSHA256: plan.ImageSHA256, Limits: "Sequential source-bound reads, not atomic UI state, visual verification, hook ABI proof or runtime handover. Synthetic peer provenance is never native qualification."}
	var runtime ProbeMemoryRuntime
	var owned ProbeProcessRecord
	var rootInfo os.FileInfo
	var sessionInfo os.FileInfo
	var connection net.Conn
	var records ProbeRecordBundle
	if len(runtimeRaw) > 0 {
		if len(runtimeRaw) > 65536 {
			return report, fmt.Errorf("probe runtime descriptor exceeds64KiB")
		}
		if err := checkJSON(checkedJSON{raw: runtimeRaw, allObjects: true, text: true, nonNull: true}); err != nil {
			return report, err
		}
		decoder := json.NewDecoder(bytes.NewReader(runtimeRaw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&runtime); err != nil {
			return report, err
		}
		if !slices.Contains([]string{"synthetic_peer", "live", "owned_go"}, runtime.Provenance) || runtime.TimeoutMS < 1 || runtime.TimeoutMS > 1000 || !filepath.IsAbs(runtime.Root) || filepath.Clean(runtime.Root) != runtime.Root {
			return report, fmt.Errorf("probe runtime requires explicit provenance, private root and1..1000ms deadline")
		}
		if runtime.Provenance != "owned_go" && runtime.Evidence != nil || admission.SourceSchema == "go-probe-records-v1" && runtime.Provenance != "owned_go" {
			return report, fmt.Errorf("probe runtime producer and evidence format differ")
		}
		rootInfo, err = os.Lstat(runtime.Root)
		if err != nil || !rootInfo.IsDir() {
			return report, fmt.Errorf("probe runtime root must be an owned private0700 directory")
		}
		_, _, _, ownerErr := probeFileAuthority(runtime.Root, rootInfo, probePrivateDirectory)
		if ownerErr != nil {
			return report, fmt.Errorf("probe runtime root must be owned by this user")
		}
		resolved, resolveErr := filepath.EvalSymlinks(runtime.Root)
		if resolveErr != nil || resolved != runtime.Root {
			return report, fmt.Errorf("probe runtime root must not traverse symlinks")
		}
		if len(plan.Replies) != 0 || len(plan.RecordedRequests) != 0 {
			return report, fmt.Errorf("runtime acquisition must not supply saved replies or recorded requests")
		}
		_ = json.Unmarshal(plan.Admission, &records)
		if runtime.Provenance == "owned_go" && (records.GoOwner == nil || plan.BuildSHA256 != records.GoOwner.Profile.Program.SHA256 || runtime.Root != records.GoOwner.Profile.Root) {
			return report, fmt.Errorf("Go read build differs from lifecycle owner")
		}
		for _, record := range records.Records {
			if record.Role == "owned" {
				_ = json.Unmarshal(record.Data, &owned)
			}
		}
		if owned.PID <= 0 {
			return report, fmt.Errorf("probe runtime requires an admitted owned process")
		}
		report.Provenance = runtime.Provenance
	} else if len(plan.Replies) != len(plan.Requests) {
		return report, fmt.Errorf("saved probe memory requires one complete packet per read")
	} else if len(plan.RecordedRequests) != 0 && len(plan.RecordedRequests) != len(plan.Requests) {
		return report, fmt.Errorf("recorded requests require one entry per read")
	}
	// The same checks bracket acquisition. /proc is fixed for actual live reads;
	// the synthetic root is only a protocol-test namespace and stays labeled so.
	values := map[string]uint64{}
	payloads := map[string][]byte{}
	for phase := 0; phase < 2; phase++ {
		if len(runtimeRaw) > 0 {
			currentRoot, rootErr := os.Lstat(runtime.Root)
			_, _, _, rootOwnerErr := probeFileAuthority(runtime.Root, currentRoot, probePrivateDirectory)
			if rootErr != nil || !os.SameFile(rootInfo, currentRoot) || rootOwnerErr != nil {
				return ProbeMemoryReport{}, fmt.Errorf("probe runtime root identity changed")
			}
			receiptPath := filepath.Join(runtime.Root, "records.json")
			if runtime.Provenance == "owned_go" {
				if admission.SourceSchema != "go-probe-records-v1" || runtime.Evidence == nil {
					return ProbeMemoryReport{}, fmt.Errorf("Go runtime requires its explicit immutable Go evidence")
				}
				rel, err := filepath.Rel(runtime.Root, runtime.Evidence.Path)
				if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || runtime.Evidence.Size != int64(len(plan.Admission)) || runtime.Evidence.SHA256 != fmt.Sprintf("%x", sha256.Sum256(plan.Admission)) {
					return ProbeMemoryReport{}, fmt.Errorf("Go runtime evidence is outside its owned root or differs")
				}
				receiptPath = runtime.Evidence.Path
			}
			receiptInfo, receiptErr := os.Lstat(receiptPath)
			_, _, _, receiptOwnerErr := probeFileAuthority(receiptPath, receiptInfo, probePrivateFile)
			if receiptErr != nil || !receiptInfo.Mode().IsRegular() || receiptOwnerErr != nil {
				return ProbeMemoryReport{}, fmt.Errorf("probe runtime requires a private regular session receipt")
			}
			if phase == 0 {
				sessionInfo = receiptInfo
			} else if !os.SameFile(sessionInfo, receiptInfo) {
				return ProbeMemoryReport{}, fmt.Errorf("probe runtime session receipt identity changed")
			}
			receipt, receiptErr := readInput(receiptPath, 1<<20)
			if receiptErr != nil || !bytes.Equal(receipt, plan.Admission) {
				return ProbeMemoryReport{}, fmt.Errorf("probe runtime admitted session evidence changed")
			}
			// Only an owned native PCSX2 (Flatpak or Windows) has a startup receipt.
			nativeStartup := false
			if runtime.Provenance == "owned_go" {
				_, _, nativeStartup = records.GoOwner.Profile.nativePCSX2()
			}
			if nativeStartup {
				input := records.GoOwner.Step.Startup
				info, err := os.Lstat(input.Path)
				data, readErr := readInput(input.Path, 4<<20)
				if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0222 != 0 || readErr != nil || int64(len(data)) != input.Size || fmt.Sprintf("%x", sha256.Sum256(data)) != input.SHA256 || checkJSON(checkedJSON{raw: data, allObjects: true, text: true}) != nil {
					return ProbeMemoryReport{}, fmt.Errorf("owned startup evidence changed")
				}
				var startup ProbeStartupFacts
				if json.Unmarshal(data, &startup) != nil || startup.Epoch != admission.Epoch || !reflect.DeepEqual(startup.Native, owned) || !reflect.DeepEqual(startup.Launcher, records.GoOwner.Step.Launcher) || startup.Log.Path != filepath.Join(runtime.Root, fmt.Sprintf("startup-epoch-%d.log", admission.Epoch)) {
					return ProbeMemoryReport{}, fmt.Errorf("owned startup epoch/runtime linkage differs")
				}
				logInfo, statErr := os.Lstat(startup.Log.Path)
				log, logErr := readInput(startup.Log.Path, 4<<20)
				if statErr != nil || !logInfo.Mode().IsRegular() || logInfo.Mode().Perm()&0222 != 0 || logErr != nil || int64(len(log)) != startup.Log.Size || fmt.Sprintf("%x", sha256.Sum256(log)) != startup.Log.SHA256 {
					return ProbeMemoryReport{}, fmt.Errorf("owned startup log snapshot changed")
				}
				dataRoot := filepath.Join(runtime.Root, "profile", "PCSX2")
				paths, complete, startupErr := validateProbeStartup(log, dataRoot)
				if startupErr != nil || !complete || len(log) == 0 || log[len(log)-1] != '\n' || !reflect.DeepEqual(startup.Directories, paths) {
					return ProbeMemoryReport{}, fmt.Errorf("owned startup directory evidence differs: %v", startupErr)
				}
			}
			if _, err := observeProbeProcess(runtime, owned.PID, &owned, plan.BuildSHA256); err != nil {
				return ProbeMemoryReport{}, err
			}
			if phase == 0 {
				if runtime.Provenance == "owned_go" && records.GoOwner.Profile.Flatpak != nil && (owned.PINESocket == "" || !filepath.IsAbs(owned.PINESocket) || filepath.Clean(owned.PINESocket) != owned.PINESocket) {
					return ProbeMemoryReport{}, fmt.Errorf("owned namespace endpoint is unavailable")
				}
				connection, err = connectProbePINE(runtime, owned, plan.BuildSHA256, time.Duration(runtime.TimeoutMS)*time.Millisecond)
				if err != nil {
					var op *net.OpError
					if errors.As(err, &op) && op.Op == "dial" {
						return ProbeMemoryReport{}, fmt.Errorf("probe read-only connection failed: %w", err)
					}
					return ProbeMemoryReport{}, err
				}
				defer connection.Close()
				if err := connection.SetDeadline(time.Now().Add(time.Duration(runtime.TimeoutMS) * time.Millisecond)); err != nil {
					return ProbeMemoryReport{}, err
				}
			} else {
				report.ProcessGuarded = runtime.Provenance == "live" || runtime.Provenance == "owned_go"
			}
		}
		if phase == 1 {
			break
		}
		for index, request := range plan.Requests {
			requestBytes := make([]byte, 9)
			binary.LittleEndian.PutUint32(requestBytes, 9)
			requestBytes[4] = *request.Opcode
			binary.LittleEndian.PutUint32(requestBytes[5:], *request.Address)
			width := 1 << *request.Opcode
			// Saved replies go through the same framing as live ones, so a replay
			// exercises every length, truncation and status branch of the wire.
			var reply []byte
			var frameErr error
			if connection == nil {
				saved, decodeErr := hex.DecodeString(plan.Replies[index])
				if decodeErr != nil {
					return ProbeMemoryReport{}, fmt.Errorf("probe packet requires hexadecimal bytes")
				}
				reader := bytes.NewReader(saved)
				var sent bytes.Buffer
				reply, frameErr = exchangeProbeFrame(struct {
					io.Reader
					io.Writer
				}{reader, &sent}, requestBytes, 5+width)
				if frameErr != nil {
					return ProbeMemoryReport{}, frameErr
				}
				// The framing reads only the declared length; a trailing byte
				// behind a correct header must not hide in the saved packet.
				if reader.Len() != 0 {
					return ProbeMemoryReport{}, fmt.Errorf("unexpected probe packet length")
				}
				if len(plan.RecordedRequests) > 0 {
					recorded, recordedErr := hex.DecodeString(plan.RecordedRequests[index])
					if recordedErr != nil || !bytes.Equal(sent.Bytes(), recorded) {
						return ProbeMemoryReport{}, fmt.Errorf("replayed request differs from the recorded request")
					}
				}
			} else {
				reply, frameErr = exchangeProbeFrame(connection, requestBytes, 5+width)
				if frameErr != nil {
					return ProbeMemoryReport{}, frameErr
				}
			}
			var padded [8]byte
			copy(padded[:], reply[5:])
			value := binary.LittleEndian.Uint64(padded[:])
			if expected, guard := plan.WordGuards[request.ID]; guard && value != uint64(expected) {
				return ProbeMemoryReport{}, fmt.Errorf("probe diagnostic word guard differs at %s", request.ID)
			}
			values[request.ID] = value
			payloads[request.ID] = reply[5:]
			report.Observations = append(report.Observations, ProbeMemoryObservation{ID: request.ID, RequestHex: hex.EncodeToString(requestBytes), ReplyHex: hex.EncodeToString(reply), Value: value})
		}
	}
	report.Decoded, err = decodeProbeMemory(requests, payloads, values, plan.Decoders)
	return report, err
}

// replayProbeMemoryObservations replays recorded typed reads through the
// saved branch of readProbeMemory, so a replay uses the live framing. base is
// the caller's plan: version, source, admission, build, decoders, guards,
// diagnostic version and image. Each observation gives one request (its ID,
// and the opcode and address parsed from its request_hex), its saved reply,
// and its request bytes, which the reader compares with what the replay
// sends, so a recorded request with a non-canonical header is refused, not
// rebuilt. base's requests, replies and recorded requests are replaced.
// Comparing the result with the recorded report is the caller's.
func replayProbeMemoryObservations(base ProbeMemoryBundle, observations []ProbeMemoryObservation) (ProbeMemoryReport, error) {
	plan := base
	plan.Requests, plan.Replies, plan.RecordedRequests = nil, nil, nil
	for _, observation := range observations {
		packet, err := hex.DecodeString(observation.RequestHex)
		if err != nil || len(packet) != 9 {
			return ProbeMemoryReport{}, fmt.Errorf("recorded read %s lacks its request packet", observation.ID)
		}
		opcode, address := packet[4], binary.LittleEndian.Uint32(packet[5:])
		plan.Requests = append(plan.Requests, ProbeMemoryRequest{ID: observation.ID, Opcode: &opcode, Address: &address})
		plan.Replies = append(plan.Replies, observation.ReplyHex)
		plan.RecordedRequests = append(plan.RecordedRequests, observation.RequestHex)
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return ProbeMemoryReport{}, err
	}
	return readProbeMemory(raw, nil)
}

// probeReplayCuts are the truncated-packet replays of one recorded reply of
// L = 5 + width bytes, one per read boundary of exchangeProbeFrame, each with
// the exact refusal it must give. io.ReadFull gives a plain EOF only when a
// read returns no byte (the empty reply and the cut after the length);
// "partial" is a well-formed packet one byte short, whose own length field
// says so, and "one byte long" keeps a correct header with a trailing byte
// the drain check must find. For a u8 read "status only" and "one byte short"
// keep the same bytes.
var probeReplayCuts = []struct {
	Name    string
	Cut     func(reply []byte) []byte
	Refusal string
}{
	{"empty", func(reply []byte) []byte { return nil }, "incomplete probe packet: EOF"},
	{"inside the length", func(reply []byte) []byte { return reply[:2] }, "incomplete probe packet: unexpected EOF"},
	{"length only", func(reply []byte) []byte { return reply[:4] }, "incomplete probe packet: EOF"},
	{"status only", func(reply []byte) []byte { return reply[:5] }, "incomplete probe packet: unexpected EOF"},
	{"one byte short", func(reply []byte) []byte { return reply[:len(reply)-1] }, "incomplete probe packet: unexpected EOF"},
	{"partial", func(reply []byte) []byte {
		short := bytes.Clone(reply[:len(reply)-1])
		binary.LittleEndian.PutUint32(short, uint32(len(short)))
		return short
	}, "unexpected probe packet length"},
	{"one byte long", func(reply []byte) []byte { return append(bytes.Clone(reply), 0) }, "unexpected probe packet length"},
}
