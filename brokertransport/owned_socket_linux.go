//go:build linux

package brokertransport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	standaloneDirectoryMode = os.FileMode(0o750)
	standaloneSocketMode    = os.FileMode(0o660)
	standaloneProbeTimeout  = 100 * time.Millisecond
)

type standaloneSocketIdentity struct {
	device uint64
	inode  uint64
}

// OwnedSocket owns a root-created listener and the single filesystem inode
// at which it was bound. The caller chooses the deployment and role.
type OwnedSocket struct {
	path     string
	listener *net.UnixListener
	gid      uint32
	identity standaloneSocketIdentity
}

func (s *OwnedSocket) Path() string                { return s.path }
func (s *OwnedSocket) Listener() *net.UnixListener { return s.listener }

// VerifyPath checks that an admitted path still names this socket's inode.
func (s *OwnedSocket) VerifyPath(path string) error {
	identity, err := inspectStandaloneSocket(path, s.gid)
	if err != nil {
		return err
	}
	if identity != s.identity {
		return errors.New("path does not name the owned broker socket")
	}
	return nil
}

// VerifySocketDirectory verifies a canonical broker-owned directory, not the
// caller's product-specific rules for admitting its ancestors.
func VerifySocketDirectory(socketRoot string, socketGID uint32) error {
	if socketGID == 0 || socketRoot == "" || socketRoot == "/" || !filepath.IsAbs(socketRoot) || filepath.Clean(socketRoot) != socketRoot || strings.ContainsAny(socketRoot, "\x00\r\n\t") {
		return errors.New("standalone broker socket root is not canonical")
	}
	info, err := os.Lstat(socketRoot)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != standaloneDirectoryMode.Perm() {
		return errors.New("standalone broker socket root is unsafe")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Gid != socketGID {
		return errors.New("standalone broker socket root ownership is unsafe")
	}
	return nil
}

func ownedSocketPath(root, name string, gid uint32) (string, error) {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, "\x00\r\n\t") {
		return "", errors.New("broker socket name is not local to its directory")
	}
	if err := VerifySocketDirectory(root, gid); err != nil {
		return "", err
	}
	return filepath.Join(root, name), nil
}

// ReapStaleSocket refuses active sockets and unowned filesystem entries.
func ReapStaleSocket(root, name string, gid uint32) error {
	path, err := ownedSocketPath(root, name, gid)
	if err != nil {
		return err
	}
	return prepareStandalonePath(path, gid)
}

// BindOwnedSocket opens an endpoint after checking any prior socket for staleness.
func BindOwnedSocket(root, name string, gid uint32) (*OwnedSocket, error) {
	path, err := ownedSocketPath(root, name, gid)
	if err != nil {
		return nil, err
	}
	if err := prepareStandalonePath(path, gid); err != nil {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("bind standalone broker socket: %w", err)
	}
	return claimBoundBrokerSocket(listener, path, gid)
}

// ErrSocketPathNotVacant indicates that a generation path was not verified vacant.
var ErrSocketPathNotVacant = errors.New("broker socket generation path is not vacant")

// BindFreshCredentialSocket never takes over an existing generation path.
// Request writer credentials from the first byte, before a peer can connect.
func BindFreshCredentialSocket(ctx context.Context, root, name string, gid uint32) (*OwnedSocket, error) {
	path, err := ownedSocketPath(root, name, gid)
	if err != nil {
		return nil, err
	}
	if len(path) >= len(unix.RawSockaddrUnix{}.Path) {
		return nil, errors.New("broker socket path exceeds the Unix address limit")
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return nil, ErrSocketPathNotVacant
	}
	config := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var err error
		controlErr := raw.Control(func(fd uintptr) {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1)
		})
		return errors.Join(controlErr, err)
	}}
	listener, err := config.Listen(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("bind credential broker socket: %w", err)
	}
	return claimBoundBrokerSocket(listener.(*net.UnixListener), path, gid)
}

func claimBoundBrokerSocket(listener *net.UnixListener, socketPath string, socketGID uint32) (*OwnedSocket, error) {
	// Check inode ownership before unlinking, even on a partial setup failure.
	listener.SetUnlinkOnClose(false)
	boundIdentity, identityErr := inspectBoundStandaloneSocket(socketPath)
	if identityErr != nil {
		_ = listener.Close()
		return nil, identityErr
	}
	if err := os.Chmod(socketPath, standaloneSocketMode.Perm()); err != nil || os.Chown(socketPath, 0, int(socketGID)) != nil {
		_ = listener.Close()
		_ = removeOwnedStandalonePath(socketPath, boundIdentity)
		return nil, errors.New("standalone broker socket ownership could not be established")
	}
	identity, err := inspectStandaloneSocket(socketPath, socketGID)
	if err != nil || identity != boundIdentity {
		_ = listener.Close()
		_ = removeOwnedStandalonePath(socketPath, boundIdentity)
		if err == nil {
			err = errors.New("standalone broker socket changed while establishing ownership")
		}
		return nil, err
	}
	return &OwnedSocket{path: socketPath, listener: listener, gid: socketGID, identity: identity}, nil
}

func inspectBoundStandaloneSocket(socketPath string) (standaloneSocketIdentity, error) {
	info, err := os.Lstat(socketPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 {
		return standaloneSocketIdentity{}, errors.New("bound standalone broker socket is unsafe")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Nlink != 1 {
		return standaloneSocketIdentity{}, errors.New("bound standalone broker socket identity is unsafe")
	}
	return standaloneSocketIdentity{device: uint64(stat.Dev), inode: uint64(stat.Ino)}, nil
}

func prepareStandalonePath(socketPath string, socketGID uint32) error {
	info, err := os.Lstat(socketPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != standaloneSocketMode.Perm() {
		return errors.New("standalone broker stale path is not an owned socket")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Gid != socketGID || stat.Nlink != 1 {
		return errors.New("standalone broker stale socket ownership is unsafe")
	}
	identity := standaloneSocketIdentity{device: uint64(stat.Dev), inode: uint64(stat.Ino)}
	connection, dialErr := net.DialTimeout("unix", socketPath, standaloneProbeTimeout)
	if dialErr == nil {
		_ = connection.Close()
		return errors.New("standalone broker socket is already active")
	}
	if !errors.Is(dialErr, syscall.ECONNREFUSED) && !errors.Is(dialErr, syscall.ENOENT) {
		return errors.New("standalone broker stale socket state is ambiguous")
	}
	if err := removeOwnedStandalonePath(socketPath, identity); err != nil {
		return fmt.Errorf("remove stale standalone broker socket: %w", err)
	}
	if _, err := os.Lstat(socketPath); !errors.Is(err, os.ErrNotExist) {
		return errors.New("standalone broker stale socket cleanup was not complete")
	}
	return nil
}

func inspectStandaloneSocket(socketPath string, socketGID uint32) (standaloneSocketIdentity, error) {
	info, err := os.Lstat(socketPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != standaloneSocketMode.Perm() {
		return standaloneSocketIdentity{}, errors.New("standalone broker socket identity is unsafe")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Gid != socketGID || stat.Nlink != 1 {
		return standaloneSocketIdentity{}, errors.New("standalone broker socket ownership is unsafe")
	}
	return standaloneSocketIdentity{device: uint64(stat.Dev), inode: uint64(stat.Ino)}, nil
}

func (s *OwnedSocket) Close() error {
	if s == nil {
		return nil
	}
	closeErr := s.listener.Close()
	if errors.Is(closeErr, net.ErrClosed) {
		closeErr = nil
	}
	removeErr := removeOwnedStandalonePath(s.path, s.identity)
	return errors.Join(closeErr, removeErr)
}

func removeOwnedStandalonePath(socketPath string, expected standaloneSocketIdentity) error {
	info, err := os.Lstat(socketPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || expected.inode == 0 || info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 || stat.Uid != 0 || stat.Nlink != 1 ||
		uint64(stat.Dev) != expected.device || uint64(stat.Ino) != expected.inode {
		return errors.New("standalone broker socket changed before cleanup")
	}
	return os.Remove(socketPath)
}
