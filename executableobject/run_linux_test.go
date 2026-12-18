//go:build linux

package executableobject

import (
	"errors"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestStrictOutputBoundsReaderCopy(t *testing.T) {
	output := boundedOutput{limit: 8, strict: true}
	if n, err := io.Copy(&output, strings.NewReader("12345678")); err != nil || n != 8 {
		t.Fatal("exact bounded output failed")
	}
	if n, err := io.Copy(&output, strings.NewReader("credential-sentinel")); !errors.Is(err, ErrExecutionBound) || n != 0 || output.data.String() != "12345678" || strings.Contains(err.Error(), "credential-sentinel") {
		t.Fatal("copy bypassed the output bound or echoed candidate output")
	}
}

func TestDescriptorRunnerKeepsOutputAndExitBoundaries(t *testing.T) {
	object, err := Open("/bin/sh", Policy{AllowSymlink: true, RequireRegular: true, RequireExecutable: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = object.Close() })
	const timeout = 3 * time.Second
	got, err := RunIsolated(t.Context(), object, timeout, 8, []byte("input\n"), nil, "-c", `read word; printf '%s' "$word"; printf '%s' diagnostic >&2`)
	if !errors.Is(err, ErrExecutionBound) || len(got) != 0 {
		t.Fatalf("oversized isolated diagnostics were admitted: %q, %v", got, err)
	}
	got, err = RunIsolated(t.Context(), object, timeout, 8, []byte("input\n"), nil, "-c", `read word; printf '%s' "$word"; printf notice >&2`)
	if err != nil || string(got) != "input" {
		t.Fatalf("isolated output: %q, %v", got, err)
	}
	got, err = RunCombined(t.Context(), object, timeout, 8, nil, "-c", "printf stdout; printf stderr >&2")
	if !errors.Is(err, ErrExecutionBound) || string(got) != "stdoutst" {
		t.Fatalf("combined bound: %q, %v", got, err)
	}
	got, err = RunCombined(t.Context(), object, timeout, 8, nil, "-c", "printf done; exit 7")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 || string(got) != "done" {
		t.Fatalf("exit status lost: %q, %v", got, err)
	}
	if err := RunQuiet(t.Context(), object, "-c", "printf discarded; printf discarded >&2"); err != nil {
		t.Fatal(err)
	}
	if err := object.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := RunCombined(t.Context(), object, timeout, 8, nil, "-c", "exit 0"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("closed executable was admitted: %v", err)
	}
}

func TestDescriptorRunnerCancelsCommandGroup(t *testing.T) {
	object, err := Open("/bin/sh", Policy{AllowSymlink: true, RequireRegular: true, RequireExecutable: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = object.Close() })
	_, err = RunCombined(t.Context(), object, 250*time.Millisecond, 32, nil, "-c", "sleep 8 & wait")
	if !errors.Is(err, ErrExecutionBound) {
		t.Fatalf("command that held a child descriptor did not time out: %v", err)
	}
}
