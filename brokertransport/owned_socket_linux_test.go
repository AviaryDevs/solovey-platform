//go:build linux

package brokertransport

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestOwnedBrokerSocketRefusesCollisionAndRemovesOwnedPath(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("TARGET_EVIDENCE_REQUIRED: root ownership is required for standalone namespace tests")
	}
	root := t.TempDir()
	const socketGID = 1
	if err := os.Chown(root, 0, socketGID); err != nil || os.Chmod(root, 0o750) != nil {
		t.Fatal("prepare root-owned socket fixture")
	}
	const name = "test.sock"
	path := filepath.Join(root, name)
	endpoint, err := BindOwnedSocket(root, name, socketGID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = endpoint.Close() })
	if endpoint.Path() != path || endpoint.Listener().Addr().String() != path {
		t.Fatalf("bound path = %q, listener = %q", endpoint.Path(), endpoint.Listener().Addr())
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode().Perm() != 0o660 || stat.Uid != 0 || stat.Gid != socketGID {
		t.Fatal("bound socket identity is unsafe")
	}
	if other, err := BindOwnedSocket(root, name, socketGID); err == nil {
		_ = other.Close()
		t.Fatal("second broker acquired an active socket")
	}
	if err := endpoint.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("owned socket remained after close")
	}
}

func TestOwnedBrokerSocketReplacesOnlyExpectedStaleSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("TARGET_EVIDENCE_REQUIRED: root ownership is required for standalone namespace tests")
	}
	root := t.TempDir()
	const socketGID = 1
	if err := os.Chown(root, 0, socketGID); err != nil || os.Chmod(root, 0o750) != nil {
		t.Fatal("prepare root-owned socket fixture")
	}
	const name = "test.sock"
	path := filepath.Join(root, name)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if err := listener.Close(); err != nil || os.Chown(path, 0, socketGID) != nil || os.Chmod(path, 0o660) != nil {
		t.Fatal("prepare expected stale socket")
	}
	if other, err := BindFreshCredentialSocket(context.Background(), root, name, socketGID); !errors.Is(err, ErrSocketPathNotVacant) {
		_ = other.Close()
		t.Fatalf("fresh-only endpoint did not classify the stale socket refusal: %v", err)
	}
	set, err := BindOwnedSocket(root, name, socketGID)
	if err != nil {
		t.Fatalf("expected stale socket was not replaced: %v", err)
	}
	if err := set.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOwnedBrokerSocketRefusesWrongStaleSocketMode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("TARGET_EVIDENCE_REQUIRED: root ownership is required for standalone namespace tests")
	}
	root := t.TempDir()
	const socketGID = 1
	if err := os.Chown(root, 0, socketGID); err != nil || os.Chmod(root, 0o750) != nil {
		t.Fatal("prepare root-owned socket fixture")
	}
	const name = "test.sock"
	path := filepath.Join(root, name)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if err := listener.Close(); err != nil || os.Chown(path, 0, socketGID) != nil || os.Chmod(path, 0o600) != nil {
		t.Fatal("prepare wrong-mode stale socket")
	}
	if _, err := BindOwnedSocket(root, name, socketGID); err == nil {
		t.Fatal("wrong-mode stale socket was removed")
	}
}

func TestOwnedBrokerSocketRefusesUnknownStaleObjects(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("TARGET_EVIDENCE_REQUIRED: root ownership is required for standalone namespace tests")
	}
	const socketGID = 1
	for name, prepare := range map[string]func(string) error{
		"regular": func(path string) error { return os.WriteFile(path, []byte("foreign"), 0o660) },
		"symlink": func(path string) error { return os.Symlink("missing", path) },
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chown(root, 0, socketGID); err != nil || os.Chmod(root, 0o750) != nil {
				t.Fatal("prepare root-owned socket fixture")
			}
			const socketName = "test.sock"
			if err := prepare(filepath.Join(root, socketName)); err != nil {
				t.Fatal(err)
			}
			if _, err := BindOwnedSocket(root, socketName, socketGID); err == nil {
				t.Fatal("unknown stale object was removed")
			}
		})
	}
}

func TestOwnedBrokerSocketClosePreservesReplacementInode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required for broker socket tests")
	}
	root := t.TempDir()
	const socketGID = 1
	if err := os.Chown(root, 0, socketGID); err != nil || os.Chmod(root, 0o750) != nil {
		t.Fatal("prepare root-owned socket fixture")
	}
	const name = "test.sock"
	endpoint, err := BindFreshCredentialSocket(t.Context(), root, name, socketGID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = endpoint.Close() })
	if err := os.Rename(endpoint.Path(), filepath.Join(root, "retired.sock")); err != nil {
		t.Fatal(err)
	}
	replacement, err := BindFreshCredentialSocket(t.Context(), root, name, socketGID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = replacement.Close() })
	if err := endpoint.Close(); err == nil {
		t.Fatal("cleanup did not reject a changed socket inode")
	}
	if err := replacement.VerifyPath(endpoint.Path()); err != nil {
		t.Fatalf("cleanup removed the replacement: %v", err)
	}
}
