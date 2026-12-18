//go:build linux

package executableobject

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

var ErrExecutionBound = errors.New("execution exceeded its bound")

// Descriptor is an already-admitted executable held open by the caller.
// Platform supplies the execution mechanism; callers own the operation,
// arguments, input and the authority that admitted the descriptor.
type Descriptor interface {
	File() *os.File
	Label() string
	ExecPath(int) string
	Revalidate() error
}

const childDescriptor = "/proc/self/fd/3"

func bound(ctx context.Context, object Descriptor, timeout time.Duration, limit int) error {
	if ctx == nil || ctx.Err() != nil || timeout <= 0 || limit <= 0 || object == nil ||
		object.File() == nil || object.ExecPath(0) != childDescriptor || object.Revalidate() != nil {
		return ErrUnavailable
	}
	return nil
}

func descriptorCommand(ctx context.Context, object Descriptor, input []byte, args []string) *exec.Cmd {
	command := exec.CommandContext(ctx, childDescriptor, args...)
	command.ExtraFiles = []*os.File{object.File()}
	command.Env = []string{"LANG=C", "LC_ALL=C"}
	if input != nil {
		command.Stdin = bytes.NewReader(input)
	}
	return command
}

// RunCombined captures one bounded output stream for an installed native tool.
// The retained prefix and ErrExecutionBound distinguish timeout/overflow from
// an executable's exit status. Input is optional and owned by the caller.
func RunCombined(ctx context.Context, object Descriptor, timeout time.Duration, limit int, input []byte, args ...string) ([]byte, error) {
	if err := bound(ctx, object, timeout, limit); err != nil {
		return nil, err
	}
	deadline, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := descriptorCommand(deadline, object, input, args)
	command.Args[0] = object.Label()
	command.Dir = "/"
	command.Env = append(command.Env, "PATH=/usr/sbin:/usr/bin:/sbin:/bin")
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	command.Cancel = func() error {
		if command.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	command.WaitDelay = 250 * time.Millisecond
	output := boundedOutput{limit: limit}
	command.Stdout, command.Stderr = &output, &output
	err := command.Run()
	if output.truncated || deadline.Err() != nil {
		return output.data.Bytes(), ErrExecutionBound
	}
	if object.Revalidate() != nil {
		return output.data.Bytes(), ErrUnavailable
	}
	return output.data.Bytes(), err
}

// RunIsolated keeps stderr separate and fails if either stream exceeds its
// bound. Cancellation kills only the command's process group. An optional
// attested credential drops the child to the caller-selected principal.
func RunIsolated(ctx context.Context, object Descriptor, timeout time.Duration, limit int, input []byte, credential *syscall.Credential, args ...string) ([]byte, error) {
	if err := bound(ctx, object, timeout, limit); err != nil {
		return nil, err
	}
	deadline, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := descriptorCommand(deadline, object, input, args)
	if credential == nil {
		command.Args[0] = object.Label()
	}
	command.Dir = "/"
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL, Credential: credential}
	command.Cancel = func() error {
		if command.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	command.WaitDelay = 250 * time.Millisecond
	output := boundedOutput{limit: limit, strict: true}
	diagnostics := boundedOutput{limit: limit, strict: true}
	command.Stdout, command.Stderr = &output, &diagnostics
	err := command.Run()
	if output.truncated || diagnostics.truncated || deadline.Err() != nil {
		return nil, ErrExecutionBound
	}
	if err != nil {
		return nil, err
	}
	if object.Revalidate() != nil {
		return nil, ErrUnavailable
	}
	return output.data.Bytes(), nil
}

type boundedOutput struct {
	data      bytes.Buffer
	limit     int
	strict    bool
	truncated bool
}

func (w *boundedOutput) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := w.limit - w.data.Len(); n > remaining {
		w.truncated = true
		if w.strict {
			return 0, ErrExecutionBound
		}
		p = p[:remaining]
	}
	_, _ = w.data.Write(p)
	return n, nil
}
