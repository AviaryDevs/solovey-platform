//go:build linux

package listenerevidence

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	hostfacts "github.com/AviaryDevs/solovey-host/componenthost/hostsurface"
	processevidence "github.com/AviaryDevs/solovey-platform/processevidence"
)

func TestParseProcNetExcludesConnectedUDPClientPorts(t *testing.T) {
	data := []byte(strings.Join([]string{
		"sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode",
		"0: 00000000:C001 0100007F:0035 01 0:0 0:0 0 1000 0 101",
		"1: 00000000:14E9 00000000:0000 07 0:0 0:0 0 1000 0 102",
	}, "\n"))
	rows := parseProcNet(data, hostfacts.NetworkUDP, hostfacts.FamilyIPv4)
	if len(rows) != 1 || rows[0].Port != 5353 || rows[0].Inode != "102" {
		t.Fatalf("UDP listener rows = %#v", rows)
	}
}

func TestObservePlatformProjectsRealProcSocketProcessEvidence(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)

	snapshot, err := ObserveInventory(context.Background(), hostfacts.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	var observed *RawSocket
	for index := range snapshot.Sockets {
		candidate := &snapshot.Sockets[index]
		if candidate.Network == hostfacts.NetworkTCP && candidate.Family == hostfacts.FamilyIPv4 && candidate.Bind == "127.0.0.1" && candidate.Port == port {
			observed = candidate
			break
		}
	}
	if observed == nil || len(observed.Processes) != 1 {
		t.Fatalf("real listener process projection was not found: port=%d observed=%#v", port, observed)
	}
	process := observed.Processes[0]
	start, startErr := strconv.ParseUint(process.StartTime, 10, 64)
	if process.PID != os.Getpid() || process.ParentPID < 0 || process.SessionID < 0 || startErr != nil || start == 0 ||
		process.Executable == "" || process.ExeDevice == 0 || process.ExeInode == 0 || process.UID != os.Getuid() || process.GID != os.Getgid() ||
		process.ProviderRevision != processevidence.RevisionV2 || len(process.EvidenceRevision) != 64 {
		t.Fatalf("real /proc process projection is incomplete: %#v", process)
	}
}

func TestSocketTableInventoryAndProofKeepSeparateAdmission(t *testing.T) {
	data := []byte(strings.Join([]string{
		"sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode",
		"0: 0100007F:01BB 00000000:0000 0A 0:0 0:0 0 1000 0 101",
		"1: 0000000000000000FFFF00000100007F:01BB 00000000:0000 0A 0:0 0:0 0 1000 0 102",
	}, "\n"))
	inventory := parseProcNet(data, hostfacts.NetworkTCP, hostfacts.FamilyIPv4)
	if len(inventory) != 2 || inventory[0].Bind != "127.0.0.1" || inventory[1].Inode != "102" {
		t.Fatalf("unexpected listener inventory: %#v", inventory)
	}
	proof, err := parseSocketTable(data, hostfacts.NetworkTCP, hostfacts.FamilyIPv4, nil)
	if err != nil || len(proof) != 1 || proof[0].Bind != "127.0.0.1" || proof[0].Inode != "101" {
		t.Fatalf("unexpected listener proof: %#v (%v)", proof, err)
	}
}
