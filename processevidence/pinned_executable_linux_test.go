//go:build linux

package processevidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPinnedMappedExecutableKeepsOnlyTheAttestedObject(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a distinct root-owned executable")
	}
	path := filepath.Join(t.TempDir(), "mapped-peer.test")
	copyProcessFixture(t, os.Args[0], path)
	command := exec.Command(path, "-test.run=^TestMappedExecutableObjectHelper$")
	command.Env = append(os.Environ(), "SUI_MAPPED_EXECUTABLE_HELPER=1")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	})
	pid := command.Process.Pid
	fact, err := Observe(pid)
	if err != nil {
		t.Fatal(err)
	}
	if denied, err := PinMappedExecutable(pid, fact.ExeDevice, fact.ExeInode, strings.Repeat("0", 64)); err == nil {
		_ = denied.Close()
		t.Fatal("pinned an executable with an untrusted digest")
	}
	pin, err := PinMappedExecutable(pid, fact.ExeDevice, fact.ExeInode, fact.ExeDigest)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pin.Close() })
	if err := pin.CheckMapping(); err != nil {
		t.Fatal(err)
	}
	if got, err := pin.Observe(pid); err != nil || got.Revision != fact.Revision {
		t.Fatalf("pinned observation differs from full attestation: %v", err)
	}
	if _, err := pin.Observe(os.Getpid()); err == nil {
		t.Fatal("pinned evidence accepted a different process")
	}
	if file, err := os.OpenFile(path, os.O_WRONLY, 0); errors.Is(err, unix.ETXTBSY) {
		t.Log("executing inode excludes writers with ETXTBSY")
	} else if err == nil {
		_ = file.Close()
		t.Log("executing inode is writable; full hashing is required")
	} else {
		t.Fatalf("unexpected write-open result: %v", err)
	}
	if err := os.Chmod(path, 0o500); err != nil {
		t.Fatal(err)
	}
	if _, err := pin.Observe(pid); err == nil {
		t.Fatal("pinned evidence accepted changed metadata")
	}
	if err := pin.CheckMapping(); err == nil {
		t.Fatal("readiness missed changed executable metadata")
	}
	if err := os.Chmod(path, 0o555); err != nil {
		t.Fatal(err)
	}
	refreshed, err := PinMappedExecutable(pid, fact.ExeDevice, fact.ExeInode, fact.ExeDigest)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = refreshed.Close() })
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	copyProcessFixture(t, os.Args[0], path)
	if _, err := refreshed.Observe(pid); err == nil {
		t.Fatal("pinned evidence accepted a deleted executable after replacement")
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := pin.Observe(pid); err == nil {
		t.Fatal("closed executable authority remained usable")
	}
}

func TestPinnedMappedExecutableRehashesWithoutTextWriteExclusion(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a distinct root-owned object")
	}
	path := filepath.Join(t.TempDir(), "inactive-peer")
	content := []byte("trusted fixture")
	if err := os.WriteFile(path, content, 0o700); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	var stamp unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stamp); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	pin, err := pinMappedExecutable(file, os.Getpid(), uint64(stamp.Dev), stamp.Ino, digest)
	if err != nil {
		t.Fatal(err)
	}
	current, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer current.Close()
	if got, err := pin.digestFor(current, os.Getpid(), stamp, false); err != nil || got != digest {
		t.Fatalf("full digest: %q, %v", got, err)
	}
	if offset, err := current.Seek(0, io.SeekCurrent); err != nil || offset != int64(len(content)) {
		t.Fatalf("fallback did not read the contents: offset=%d, err=%v", offset, err)
	}
	if _, err := current.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	pin.digest = strings.Repeat("0", 64)
	if _, err := pin.digestFor(current, os.Getpid(), stamp, false); err == nil {
		t.Fatal("accepted a stale digest on a writable inode")
	}
}
