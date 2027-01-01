package audit

import (
	"context"
	"errors"
	"testing"

	"github.com/CrAnish07/Terminal-Security-Agent/internal/executor"
	"github.com/CrAnish07/Terminal-Security-Agent/internal/report"
)

type fakeRunner struct {
	output string
	err    error
}

func (f fakeRunner) Run(_ context.Context, c executor.Command) (executor.Output, error) {
	if c != executor.ListListeners {
		return executor.Output{}, errors.New("unexpected command")
	}
	return executor.Output{Data: []byte(f.output), Format: executor.FormatSS}, f.err
}

func TestListeners(t *testing.T) {
	r, err := Run(context.Background(), "listeners", fakeRunner{output: "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 128 [::1]:80 [::]:*\nudp UNCONN 0 0 [::]:53 [::]:*\n"})
	if err != nil || !r.Successful() {
		t.Fatalf("run: %+v %v", r, err)
	}
	if got := len(r.Checks[0].Findings); got != 2 {
		t.Fatalf("got %d findings, want 2", got)
	}
}

func TestIncompleteChecks(t *testing.T) {
	for _, tc := range []struct {
		runner fakeRunner
		status string
	}{
		{fakeRunner{err: executor.ErrUnavailable}, report.StatusSkipped},
		{fakeRunner{err: errors.New("failed")}, report.StatusError},
		{fakeRunner{output: "unexpected output"}, report.StatusError},
		{fakeRunner{output: "tcp LISTEN 0 128 bad-address peer"}, report.StatusError},
	} {
		r, err := Run(context.Background(), "listeners", tc.runner)
		if err != nil || r.Successful() || r.Checks[0].Status != tc.status {
			t.Fatalf("got %+v, %v; want %s", r, err, tc.status)
		}
	}
}

func TestUnknownScope(t *testing.T) {
	if _, err := Run(context.Background(), "unknown", fakeRunner{}); err == nil {
		t.Fatal("expected invalid scope error")
	}
}

func TestLsofListeners(t *testing.T) {
	output := "p42\nf1\ntIPv4\nPTCP\nn*:80\nf2\ntIPv6\nPTCP\nn[::1]:80\np43\nf3\ntIPv6\nPUDP\nn*:5353\nf4\ntIPv6\nPUDP\nn[::1]:1234->[::1]:443\nf5\ntIPv4\nPUDP\nn*:*\n"
	listeners, err := parseLsof(output)
	if err != nil || len(listeners) != 3 {
		t.Fatalf("listeners: %+v, error: %v", listeners, err)
	}
	if listeners[0].evidence() != "tcp IPv4 *:80" || listeners[2].evidence() != "udp IPv6 *:5353" {
		t.Fatalf("unexpected evidence: %+v", listeners)
	}
	if _, err := parseLsof("p1\nf1\nn*:80\n"); err == nil {
		t.Fatal("expected malformed protocol error")
	}
}
