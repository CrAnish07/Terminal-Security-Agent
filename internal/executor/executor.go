// Package executor runs a small set of predefined, read-only system utilities.
package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const (
	timeout     = 5 * time.Second
	outputLimit = 1 << 20
)

// ErrUnavailable indicates that a required utility is not installed or supported.
var ErrUnavailable = errors.New("utility unavailable")

// Command identifies an approved operation. Callers cannot supply arguments.
type Command string

const (
	ListListeners  Command = "list-listeners"
	SSHConfig      Command = "ssh-config"
	FirewallStatus Command = "firewall-status"
	ListAccounts   Command = "list-accounts"
)

// OutputFormat identifies the utility's machine-readable output.
type OutputFormat string

const (
	FormatSS            OutputFormat = "ss"
	FormatLsof          OutputFormat = "lsof"
	FormatSSHD          OutputFormat = "sshd"
	FormatUFW           OutputFormat = "ufw"
	FormatFirewalld     OutputFormat = "firewalld"
	FormatAppleFirewall OutputFormat = "apple-firewall"
	FormatDSCL          OutputFormat = "dscl"
)

// Output contains the output of an approved operation.
type Output struct {
	Data   []byte
	Format OutputFormat
}

// Runner executes approved operations.
type Runner interface {
	Run(context.Context, Command) (Output, error)
}

// System runs approved operations using system utility paths.
type System struct{}

// Run executes a fixed command without invoking a shell.
func (System) Run(ctx context.Context, command Command) (Output, error) {
	if command != ListListeners && command != SSHConfig && command != FirewallStatus && command != ListAccounts {
		return Output{}, fmt.Errorf("unapproved command %q", command)
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return Output{}, fmt.Errorf("%w: Linux or macOS required", ErrUnavailable)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if command == ListAccounts {
		if runtime.GOOS != "darwin" {
			return Output{}, fmt.Errorf("%w: dscl requires macOS", ErrUnavailable)
		}
		path := findUtility("/usr/bin/dscl")
		if path == "" {
			return Output{}, fmt.Errorf("%w: dscl not found", ErrUnavailable)
		}
		data, err := runUtility(ctx, path, false, ".", "-list", "/Users", "UniqueID")
		return Output{Data: data, Format: FormatDSCL}, err
	}
	if command == SSHConfig {
		path := findUtility("/usr/sbin/sshd", "/sbin/sshd")
		if path == "" {
			return Output{}, fmt.Errorf("%w: sshd not found in system directories", ErrUnavailable)
		}
		// Newer OpenSSH versions support -G without requiring host keys.
		data, err := runUtility(ctx, path, false, "-G")
		if err != nil && ctx.Err() == nil {
			data, err = runUtility(ctx, path, false, "-T")
		}
		return Output{Data: data, Format: FormatSSHD}, err
	}
	if command == FirewallStatus {
		var path string
		var format OutputFormat
		var args []string
		if runtime.GOOS == "darwin" {
			path = findUtility("/usr/libexec/ApplicationFirewall/socketfilterfw")
			format, args = FormatAppleFirewall, []string{"--getglobalstate"}
		} else if path = findUtility("/usr/sbin/ufw", "/sbin/ufw"); path != "" {
			format, args = FormatUFW, []string{"status"}
		} else {
			path = findUtility("/usr/bin/firewall-cmd", "/usr/sbin/firewall-cmd", "/bin/firewall-cmd")
			format, args = FormatFirewalld, []string{"--state"}
		}
		if path == "" {
			return Output{}, fmt.Errorf("%w: supported firewall manager not found", ErrUnavailable)
		}
		data, err := runUtility(ctx, path, false, args...)
		return Output{Data: data, Format: format}, err
	}

	switch runtime.GOOS {
	case "linux":
		path := findUtility("/usr/bin/ss", "/usr/sbin/ss", "/bin/ss", "/sbin/ss")
		if path == "" {
			return Output{}, fmt.Errorf("%w: ss not found in system directories", ErrUnavailable)
		}
		data, err := runUtility(ctx, path, false, "-H", "-lntu")
		return Output{Data: data, Format: FormatSS}, err
	case "darwin":
		path := findUtility("/usr/sbin/lsof", "/usr/bin/lsof")
		if path == "" {
			return Output{}, fmt.Errorf("%w: lsof not found in system directories", ErrUnavailable)
		}
		tcp, err := runUtility(ctx, path, true, "-nP", "-iTCP", "-sTCP:LISTEN", "-FfntP")
		if err != nil {
			return Output{}, err
		}
		udp, err := runUtility(ctx, path, true, "-nP", "-iUDP", "-FfntP")
		if err != nil {
			return Output{}, err
		}
		if len(tcp)+len(udp) > outputLimit {
			return Output{}, errors.New("list listeners: output limit exceeded")
		}
		return Output{Data: append(tcp, udp...), Format: FormatLsof}, nil
	default:
		return Output{}, fmt.Errorf("%w: Linux or macOS required", ErrUnavailable)
	}
}

func findUtility(candidates ...string) string {
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return candidate
		}
	}
	return ""
}

func runUtility(ctx context.Context, path string, allowNoMatches bool, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin:/bin:/sbin", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	out := &limitedBuffer{limit: outputLimit}
	errOut := &limitedBuffer{limit: 4096}
	cmd.Stdout, cmd.Stderr = out, errOut
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("utility: %w", ctx.Err())
	}
	if out.truncated {
		return nil, errors.New("utility output limit exceeded")
	}
	var exitErr *exec.ExitError
	if len(args) == 1 && args[0] == "--state" && errors.As(err, &exitErr) && exitErr.ExitCode() == 252 && strings.TrimSpace(out.String()) == "not running" && errOut.Len() == 0 {
		return out.Bytes(), nil
	}
	if allowNoMatches && errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && out.Len() == 0 && errOut.Len() == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("utility: %w: %s", err, errOut.String())
	}
	return out.Bytes(), nil
}

type limitedBuffer struct {
	bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := b.limit - b.Len()
	if len(p) > remaining {
		p = p[:remaining]
		b.truncated = true
	}
	_, _ = b.Buffer.Write(p)
	return n, nil
}
