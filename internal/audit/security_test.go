package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CrAnish07/Terminal-Security-Agent/internal/executor"
	"github.com/CrAnish07/Terminal-Security-Agent/internal/report"
)

type commandRunner map[executor.Command]executor.Output

func (r commandRunner) Run(_ context.Context, command executor.Command) (executor.Output, error) {
	out, ok := r[command]
	if !ok {
		return executor.Output{}, errors.New("unexpected command")
	}
	return out, nil
}

func TestFirewallStates(t *testing.T) {
	for _, tc := range []struct {
		format executor.OutputFormat
		output string
		state  string
	}{
		{executor.FormatUFW, "Status: active\n", "active"},
		{executor.FormatUFW, "Status: inactive\n", "inactive"},
		{executor.FormatFirewalld, "running\n", "active"},
		{executor.FormatFirewalld, "not running\n", "inactive"},
		{executor.FormatAppleFirewall, "Firewall is disabled. (State = 0)", "inactive"},
		{executor.FormatAppleFirewall, "Firewall is enabled. (State = 1)", "active"},
	} {
		_, state, err := firewallState(tc.format, tc.output)
		if err != nil || state != tc.state {
			t.Errorf("%s %q: got %s, %v", tc.format, tc.output, state, err)
		}
	}
	if _, _, err := firewallState(executor.FormatUFW, "permission denied"); err == nil {
		t.Fatal("expected unrecognized output to fail")
	}
}

func TestSecurityScopes(t *testing.T) {
	runner := commandRunner{
		executor.SSHConfig:      {Format: executor.FormatSSHD, Data: []byte("permitrootlogin yes\npasswordauthentication yes\npermitemptypasswords no\n")},
		executor.FirewallStatus: {Format: executor.FormatUFW, Data: []byte("Status: inactive\n")},
	}
	for _, tc := range []struct {
		scope    string
		findings int
	}{{"ssh", 2}, {"firewall", 1}} {
		r, err := Run(context.Background(), tc.scope, runner)
		if err != nil || !r.Successful() || len(r.Checks) != 1 || len(r.Checks[0].Findings) != tc.findings {
			t.Fatalf("%s: %+v, %v", tc.scope, r, err)
		}
	}
	bad := commandRunner{executor.FirewallStatus: {Format: executor.FormatUFW, Data: []byte("unknown")}}
	r, err := Run(context.Background(), "firewall", bad)
	if err != nil || r.Checks[0].Status != report.StatusError {
		t.Fatalf("unexpected result: %+v, %v", r, err)
	}
}

func TestEffectiveSSH(t *testing.T) {
	if _, err := parseEffectiveSSH("permitrootlogin yes\n"); err == nil {
		t.Fatal("expected incomplete output error")
	}
	runner := commandRunner{executor.SSHConfig: {
		Format: executor.FormatSSHD,
		Data:   []byte("permitrootlogin prohibit-password\npasswordauthentication no\npermitemptypasswords yes\n"),
	}}
	result := checkSSH(context.Background(), runner)
	if result.Status != report.StatusComplete || len(result.Findings) != 1 || result.Findings[0].Severity != "high" {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestStaticSSHIncludesAndMatch(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "conf.d"), 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"sshd_config":    "Include conf.d/*.conf\nPasswordAuthentication yes\nPermitRootLogin yes\nMatch User guest\nPermitEmptyPasswords yes\n",
		"conf.d/10.conf": "PasswordAuthentication no\n",
		"conf.d/20.conf": "PasswordAuthentication yes\nPermitRootLogin no\n",
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	settings, err := readStaticSSH(filepath.Join(dir, "sshd_config"), dir)
	if err != nil || settings["passwordauthentication"] != "no" || settings["permitrootlogin"] != "no" {
		t.Fatalf("settings: %v, %v", settings, err)
	}
	if _, ok := settings["permitemptypasswords"]; ok {
		t.Fatal("Match block should not be assessed")
	}
}

func TestStaticSSHRejectsIncludeCycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(path, []byte("Include sshd_config\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := readStaticSSH(path, dir)
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("expected include limit, got %v", err)
	}
}
