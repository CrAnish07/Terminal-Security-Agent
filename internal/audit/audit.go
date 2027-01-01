// Package audit implements predefined, read-only security checks.
package audit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/CrAnish07/Terminal-Security-Agent/internal/executor"
	"github.com/CrAnish07/Terminal-Security-Agent/internal/report"
)

// Run executes the selected checks.
func Run(ctx context.Context, scope string, runner executor.Runner) (report.Report, error) {
	checks := []struct {
		name string
		run  func(context.Context, executor.Runner) report.CheckResult
	}{
		{"listeners", checkListeners},
		{"firewall", checkFirewall},
		{"ssh", checkSSH},
		{"permissions", checkPermissions},
		{"accounts", checkAccounts},
	}
	r := report.Report{Scope: []string{}, Checks: []report.CheckResult{}}
	for _, check := range checks {
		if scope == "all" || scope == check.name {
			r.Scope = append(r.Scope, check.name)
			r.Checks = append(r.Checks, check.run(ctx, runner))
		}
	}
	if len(r.Checks) == 0 {
		return report.Report{}, fmt.Errorf("unknown audit scope %q", scope)
	}
	return r.WithSummary(), nil
}

func failedCheck(name string, err error) report.CheckResult {
	status := report.StatusError
	if errors.Is(err, executor.ErrUnavailable) {
		status = report.StatusSkipped
	}
	return report.CheckResult{Name: name, Status: status, Message: err.Error(), Findings: []report.Finding{}}
}

func checkListeners(ctx context.Context, runner executor.Runner) report.CheckResult {
	result := report.CheckResult{Name: "listeners", Findings: []report.Finding{}}
	output, err := runner.Run(ctx, executor.ListListeners)
	if err != nil {
		result.Status = report.StatusError
		if errors.Is(err, executor.ErrUnavailable) {
			result.Status = report.StatusSkipped
		}
		result.Message = err.Error()
		return result
	}
	var listeners []listener
	switch output.Format {
	case executor.FormatSS:
		listeners, err = parseSS(string(output.Data))
	case executor.FormatLsof:
		listeners, err = parseLsof(string(output.Data))
	default:
		err = fmt.Errorf("unknown listener output format %q", output.Format)
	}
	if err != nil {
		result.Status = report.StatusError
		result.Message = err.Error()
		return result
	}
	seen := make(map[listener]bool)
	for _, l := range listeners {
		if (l.host == "*" || l.host == "0.0.0.0" || l.host == "::") && !seen[l] {
			seen[l] = true
			result.Findings = append(result.Findings, report.Finding{
				Title:          "Listener bound to all interfaces",
				Severity:       "info",
				Evidence:       l.evidence(),
				Recommendation: "Review whether this service needs to listen on all interfaces and restrict access if appropriate.",
			})
		}
	}
	result.Status = report.StatusComplete
	result.Message = fmt.Sprintf("Observed %d TCP/UDP listeners.", len(listeners))
	if output.Format == executor.FormatLsof {
		result.Message += " Visibility depends on process permissions."
	}
	return result
}

type listener struct {
	protocol string
	address  string
	host     string
	family   string
}

func (l listener) evidence() string {
	if l.family != "" {
		return l.protocol + " " + l.family + " " + l.address
	}
	return l.protocol + " " + l.address
}

func newListener(protocol, address string) (listener, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return listener{}, fmt.Errorf("unexpected listener address %q", address)
	}
	return listener{protocol: protocol, address: address, host: host}, nil
}

func parseSS(output string) ([]listener, error) {
	var listeners []listener
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 5 || (fields[0] != "tcp" && fields[0] != "udp") {
			return nil, fmt.Errorf("unexpected ss output; listener results are incomplete")
		}
		l, err := newListener(fields[0], fields[4])
		if err != nil {
			return nil, err
		}
		listeners = append(listeners, l)
	}
	return listeners, nil
}

// parseLsof reads field output from the TCP-listener and UDP queries.
// Connected UDP sockets and sockets without a bound port are excluded.
func parseLsof(output string) ([]listener, error) {
	var listeners []listener
	var protocol, family string
	for _, line := range strings.Split(output, "\n") {
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p', 'f':
			protocol, family = "", ""
		case 't':
			family = line[1:]
		case 'P':
			protocol = strings.ToLower(line[1:])
		case 'n':
			if protocol != "tcp" && protocol != "udp" {
				return nil, fmt.Errorf("unexpected lsof protocol; listener results are incomplete")
			}
			address := line[1:]
			if strings.Contains(address, "->") {
				continue
			}
			l, err := newListener(protocol, address)
			if err != nil {
				return nil, err
			}
			if strings.HasSuffix(address, ":*") {
				continue
			}
			l.family = family
			listeners = append(listeners, l)
		}
	}
	return listeners, nil
}
