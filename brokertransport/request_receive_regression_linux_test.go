//go:build linux

package brokertransport

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const maxFixtureFrame = 512 << 10

type fixtureRequest struct {
	Version int    `json:"version"`
	Purpose string `json:"purpose,omitempty"`
}

func fixtureFrame(body string) []byte {
	result := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(result, uint32(len(body)))
	copy(result[4:], body)
	return result
}

func readFixture(connection *net.UnixConn, target *fixtureRequest) (WriterCredentials, error) {
	return ReadFrame(connection, maxFixtureFrame, func(body []byte) error {
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		return decoder.Decode(target)
	})
}

func unixConnectionPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: t.TempDir() + "/peer.sock", Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.AcceptUnix()
	if err != nil {
		_ = client.Close()
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	_ = server.SetDeadline(deadline)
	_ = client.SetDeadline(deadline)
	return server, client
}

func requireReceiveClass(t *testing.T, err error, want requestReceiveClass) {
	t.Helper()
	var failure *requestReceiveError
	if !errors.As(err, &failure) || failure.class != want {
		t.Fatalf("receive class: got %v, want %s", err, want)
	}
}

func TestCredentialFrameFailureClasses(t *testing.T) {
	for _, test := range []struct {
		name string
		data []byte
		want requestReceiveClass
	}{
		{"empty", nil, receiveEmpty},
		{"header_incomplete", []byte{0, 0}, frameIncomplete},
		{"body_incomplete", []byte{0, 0, 0, 5, '{'}, frameIncomplete},
		{"zero_length", []byte{0, 0, 0, 0}, frameLengthInvalid},
		{"oversized", []byte{0, 32, 0, 0}, frameOversized},
		{"multiple_frames", append(fixtureFrame("{}"), fixtureFrame("{}")...), frameMultiple},
		{"invalid_json", fixtureFrame("{"), frameDecodeInvalid},
		{"decoder_rejected_member", fixtureFrame(`{"secret":"not for diagnostics"}`), frameDecodeInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, client := unixConnectionPair(t)
			defer server.Close()
			defer client.Close()
			if err := PrepareConnection(server); err != nil {
				t.Fatal(err)
			}
			if len(test.data) > 0 {
				if _, err := client.Write(test.data); err != nil {
					t.Fatal(err)
				}
			}
			if err := client.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			var request fixtureRequest
			_, err := readFixture(server, &request)
			requireReceiveClass(t, err, test.want)
			owner, reason, stage, _, _ := err.(*requestReceiveError).BrokerDiagnostic()
			if owner != "broker_transport" || stage != "request_receive" || strings.Contains(reason, "secret") {
				t.Fatal("unbounded receive diagnostic")
			}
		})
	}
}

func TestCredentialFrameFragmentationAndQueuedCredentials(t *testing.T) {
	for _, prepareBeforeConnect := range []bool{false, true} {
		for _, chunk := range []int{1, 3, 4, 7, maxFixtureFrame} {
			t.Run(fmt.Sprintf("prepared_%t_chunk_%d", prepareBeforeConnect, chunk), func(t *testing.T) {
				listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: t.TempDir() + "/broker.sock", Net: "unix"})
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				if prepareBeforeConnect {
					if err := PrepareListener(listener); err != nil {
						t.Fatal(err)
					}
				}
				client, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				data := fixtureFrame(`{"version":1}`)
				// Queue the complete split frame before accept or late SO_PASSCRED.
				for offset := 0; offset < len(data); offset += chunk {
					if _, err := client.Write(data[offset:min(offset+chunk, len(data))]); err != nil {
						t.Fatal(err)
					}
				}
				if err := PrepareListener(listener); err != nil {
					t.Fatal(err)
				}
				server, err := listener.AcceptUnix()
				if err != nil {
					t.Fatal(err)
				}
				defer server.Close()
				if err := PrepareConnection(server); err != nil {
					t.Fatal(err)
				}
				_ = server.SetReadDeadline(time.Now().Add(time.Second))
				var request fixtureRequest
				writer, err := readFixture(server, &request)
				if err != nil || writer.PID != os.Getpid() || writer.UID != uint32(os.Geteuid()) || writer.GID != uint32(os.Getegid()) || request.Version != 1 {
					t.Fatalf("queued fragmented request: writer=%+v error=%v", writer, err)
				}
			})
		}
	}
}

func TestCredentialControlFailureClasses(t *testing.T) {
	valid := unix.UnixCredentials(&unix.Ucred{Pid: int32(os.Getpid()), Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())})
	unsupported := append([]byte(nil), valid...)
	(*unix.Cmsghdr)(unsafe.Pointer(&unsupported[0])).Type = unix.SCM_SECURITY
	malformed := append([]byte(nil), valid...)
	(*unix.Cmsghdr)(unsafe.Pointer(&malformed[0])).SetLen(1)
	short := append([]byte(nil), valid[:unix.CmsgLen(0)]...)
	(*unix.Cmsghdr)(unsafe.Pointer(&short[0])).SetLen(unix.CmsgLen(0))
	for _, test := range []struct {
		name string
		oob  []byte
		want requestReceiveClass
	}{
		{"missing", nil, credentialsMissing},
		{"malformed_control", malformed, controlMalformed},
		{"unsupported", unsupported, controlUnsupported},
		{"invalid_pid", unix.UnixCredentials(&unix.Ucred{Pid: 0}), credentialsMalformed},
		{"short_credentials", short, credentialsMalformed},
		{"multiple", append(append([]byte(nil), valid...), valid...), credentialsAmbiguous},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := credentialsFromControl(test.oob)
			requireReceiveClass(t, err, test.want)
		})
	}
}

func TestTruncatedRightsCannotLeakDescriptors(t *testing.T) {
	server, client := unixConnectionPair(t)
	defer server.Close()
	defer client.Close()
	if err := PrepareConnection(server); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	fds := make([]int, 40)
	for index := range fds {
		fds[index] = int(file.Fd())
	}
	before, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.WriteMsgUnix([]byte{1}, unix.UnixRights(fds...), nil); err != nil {
		t.Fatal(err)
	}
	var request fixtureRequest
	_, err = readFixture(server, &request)
	requireReceiveClass(t, err, controlTruncated)
	after, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("received descriptor leak: before=%d after=%d", len(before), len(after))
	}
}

func TestCredentialFrameRejectsWriterChangeWithinFrame(t *testing.T) {
	server, client := unixConnectionPair(t)
	defer server.Close()
	defer client.Close()
	if err := PrepareConnection(server); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte{0, 0, 16, 0}); err != nil {
		t.Fatal(err)
	}
	file, err := client.File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	child := exec.Command(os.Args[0], "-test.run=^TestInheritedSocketWriterHelper$")
	child.Env = append(os.Environ(), "SOLOVEY_TEST_PEER_WRITER=1")
	child.ExtraFiles = []*os.File{file}
	if err := child.Run(); err != nil {
		t.Fatal(err)
	}
	var request fixtureRequest
	_, err = readFixture(server, &request)
	requireReceiveClass(t, err, writerChanged)
}

func TestInheritedSocketWriterHelper(t *testing.T) {
	if os.Getenv("SOLOVEY_TEST_PEER_WRITER") != "1" {
		t.Skip("helper process only")
	}
	file := os.NewFile(3, "peer test socket")
	if file == nil {
		t.Fatal("inherited socket is absent")
	}
	defer file.Close()
	if _, err := file.Write(fixtureFrame(`{"version":1}`)); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialFrameSpansReceiveBuffer(t *testing.T) {
	server, client := unixConnectionPair(t)
	defer server.Close()
	defer client.Close()
	if err := PrepareConnection(server); err != nil {
		t.Fatal(err)
	}
	if err := client.SetWriteBuffer(4096); err != nil {
		t.Fatal(err)
	}
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	_ = client.SetWriteDeadline(time.Now().Add(5 * time.Second))
	want := strings.Repeat("x", 256<<10)
	payload, err := json.Marshal(fixtureRequest{Purpose: want})
	if err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() {
		_, err := client.Write(fixtureFrame(string(payload)))
		written <- err
	}()
	var request fixtureRequest
	writer, err := readFixture(server, &request)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if writer.PID != os.Getpid() || request.Purpose != want {
		t.Fatal("fragmented frame lost authority or bytes")
	}
}

func TestReceiveFlagClassification(t *testing.T) {
	// MSG_TRUNC is not generated by normal Linux SOCK_STREAM reads. Exercise
	// the defensive flag branch directly, without claiming a kernel witness.
	_, err := DatagramCredentials(1, unix.MSG_TRUNC, nil)
	requireReceiveClass(t, err, frameTruncated)
	_, err = DatagramCredentials(1, 0, nil)
	requireReceiveClass(t, err, credentialsMissing)
}

func TestReceiveDiagnosticsUseClosedVocabulary(t *testing.T) {
	unsafe := requestReadFailure(requestReceiveClass("/private/payload"), errors.New("secret payload"))
	owner, reason, stage, errno, _ := unsafe.(*requestReceiveError).BrokerDiagnostic()
	if owner != "broker_transport" || reason != string(receiveFailed) || stage != "request_receive" || errno != "OTHER" {
		t.Fatal("receive diagnostics escaped the closed vocabulary")
	}
}
