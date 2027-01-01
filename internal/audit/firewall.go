package audit

import (
	"context"
	"fmt"
	"strings"

	"github.com/CrAnish07/Terminal-Security-Agent/internal/executor"
	"github.com/CrAnish07/Terminal-Security-Agent/internal/report"
)

func checkFirewall(ctx context.Context, runner executor.Runner) report.CheckResult {
	out, err := runner.Run(ctx, executor.FirewallStatus)
	if err != nil {
		return failedCheck("firewall", err)
	}
	manager, state, err := firewallState(out.Format, string(out.Data))
	if err != nil {
		return failedCheck("firewall", err)
	}
	result := report.CheckResult{
		Name: "firewall", Status: report.StatusComplete, Findings: []report.Finding{},
		Message: fmt.Sprintf("%s reports %s. Other firewall backends and rule effectiveness were not assessed.", manager, state),
	}
	if state == "inactive" {
		result.Findings = append(result.Findings, report.Finding{
			Title: "Firewall manager is inactive", Severity: "info",
			Evidence:       manager + ": inactive",
			Recommendation: "Verify which firewall controls are in use and enable an appropriate policy if needed.",
		})
	}
	return result
}

func firewallState(format executor.OutputFormat, output string) (string, string, error) {
	text := strings.ToLower(strings.TrimSpace(output))
	switch format {
	case executor.FormatUFW:
		for _, line := range strings.Split(text, "\n") {
			switch strings.TrimSpace(line) {
			case "status: active":
				return "UFW", "active", nil
			case "status: inactive":
				return "UFW", "inactive", nil
			}
		}
	case executor.FormatFirewalld:
		switch text {
		case "running":
			return "firewalld", "active", nil
		case "not running":
			return "firewalld", "inactive", nil
		}
	case executor.FormatAppleFirewall:
		if strings.Contains(text, "firewall is disabled") && strings.Contains(text, "state = 0") {
			return "macOS Application Firewall", "inactive", nil
		}
		if strings.Contains(text, "firewall is enabled") && (strings.Contains(text, "state = 1") || strings.Contains(text, "state = 2") || strings.Contains(text, "state = 3")) {
			return "macOS Application Firewall", "active", nil
		}
	}
	return "", "", fmt.Errorf("unrecognized firewall status output for %q", format)
}
