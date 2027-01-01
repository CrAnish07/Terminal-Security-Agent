package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/CrAnish07/Terminal-Security-Agent/internal/executor"
	"github.com/CrAnish07/Terminal-Security-Agent/internal/report"
)

type testRunner struct{ err error }

func (r testRunner) Run(context.Context, executor.Command) (executor.Output, error) {
	return executor.Output{Data: []byte("tcp LISTEN 0 128 *:443 *:*\n"), Format: executor.FormatSS}, r.err
}

func TestAuditJSON(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"audit", "--scope", "listeners", "--format", "json"}, &out, &errOut, testRunner{})
	var r report.Report
	if code != 0 || json.Unmarshal(out.Bytes(), &r) != nil || len(r.Checks) != 1 || len(r.Checks[0].Findings) != 1 {
		t.Fatalf("code %d, output %s, stderr %s", code, out.String(), errOut.String())
	}
}

func TestAuditExitCodes(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		runner testRunner
		code   int
	}{
		{[]string{"audit"}, testRunner{executor.ErrUnavailable}, 1},
		{[]string{"audit", "--format", "bad"}, testRunner{}, 2},
		{[]string{"audit", "--scope", "bad"}, testRunner{}, 2},
		{[]string{"audit", "extra"}, testRunner{}, 2},
		{[]string{"audit", "--help"}, testRunner{}, 0},
	} {
		var out, errOut bytes.Buffer
		if code := run(tc.args, &out, &errOut, tc.runner); code != tc.code {
			t.Errorf("%v: got %d, want %d", tc.args, code, tc.code)
		}
	}
}

func TestAuditTextSummary(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"audit", "--scope", "listeners", "--format", "text"}, &out, &errOut, testRunner{})
	if code != 0 || !strings.Contains(out.String(), "Risk: informational") || !strings.Contains(out.String(), "PRIORITIZED FINDINGS") {
		t.Fatalf("code %d, output %q, stderr %q", code, out.String(), errOut.String())
	}
}
