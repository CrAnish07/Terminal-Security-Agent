package audit

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"

	"github.com/CrAnish07/Terminal-Security-Agent/internal/executor"
	"github.com/CrAnish07/Terminal-Security-Agent/internal/report"
)

var sshKeys = map[string]bool{
	"permitrootlogin":        true,
	"passwordauthentication": true,
	"permitemptypasswords":   true,
}

func checkSSH(ctx context.Context, runner executor.Runner) report.CheckResult {
	out, err := runner.Run(ctx, executor.SSHConfig)
	var settings map[string]string
	var message string
	if err == nil {
		if out.Format != executor.FormatSSHD {
			return failedCheck("ssh", fmt.Errorf("unexpected SSH configuration format %q", out.Format))
		}
		settings, err = parseEffectiveSSH(string(out.Data))
		if err != nil {
			return failedCheck("ssh", err)
		}
		message = "Evaluated sshd's default effective configuration. Connection-specific Match rules were not assessed."
	} else {
		if ctx.Err() != nil {
			return failedCheck("ssh", ctx.Err())
		}
		if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
			return failedCheck("ssh", err)
		}
		// Older sshd versions can require access to host keys. Read explicit global
		// directives when effective configuration cannot be obtained.
		settings, err = readStaticSSH("/etc/ssh/sshd_config", "/etc/ssh")
		if err != nil {
			return failedCheck("ssh", fmt.Errorf("%w: effective configuration unavailable and static configuration could not be read: %v", executor.ErrUnavailable, err))
		}
		message = "Effective configuration unavailable. Checked explicit global directives only; defaults and Match rules were not assessed."
		if len(settings) == 0 {
			message += " No relevant explicit directives found."
		}
	}
	for key, value := range settings {
		valid := value == "yes" || value == "no"
		if key == "permitrootlogin" {
			valid = valid || value == "prohibit-password" || value == "without-password" || value == "forced-commands-only"
		}
		if !valid {
			return failedCheck("ssh", fmt.Errorf("unrecognized value for %s", key))
		}
	}
	result := report.CheckResult{Name: "ssh", Status: report.StatusComplete, Message: message, Findings: []report.Finding{}}
	for _, key := range []string{"permitrootlogin", "passwordauthentication", "permitemptypasswords"} {
		value, ok := settings[key]
		if !ok {
			continue
		}
		var title, severity, recommendation string
		switch {
		case key == "permitrootlogin" && value == "yes":
			title, severity = "SSH permits root login", "medium"
			recommendation = "Consider disabling direct root login and using a named account with privilege escalation."
		case key == "passwordauthentication" && value == "yes":
			title, severity = "SSH permits password authentication", "info"
			recommendation = "Consider key-based authentication after verifying an alternative access method."
		case key == "permitemptypasswords" && value == "yes":
			title, severity = "SSH permits empty passwords", "high"
			recommendation = "Disable empty passwords and review affected accounts."
		default:
			continue
		}
		result.Findings = append(result.Findings, report.Finding{
			Title: title, Severity: severity, Evidence: key + " " + value, Recommendation: recommendation,
		})
	}
	return result
}

func parseEffectiveSSH(output string) (map[string]string, error) {
	settings := make(map[string]string)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		key := strings.ToLower(fields[0])
		if sshKeys[key] {
			if len(fields) != 2 {
				return nil, fmt.Errorf("unexpected sshd configuration output")
			}
			settings[key] = strings.ToLower(fields[1])
		}
	}
	for key := range sshKeys {
		if _, ok := settings[key]; !ok {
			return nil, fmt.Errorf("sshd output missing %s", key)
		}
	}
	return settings, nil
}

// readStaticSSH follows global Include directives in lexical order and stops
// at Match. OpenSSH uses the first value obtained for each global keyword.
func readStaticSSH(root, base string) (map[string]string, error) {
	settings := make(map[string]string)
	files, total := 0, int64(0)
	var read func(string, int) (bool, error)
	read = func(path string, depth int) (bool, error) {
		if depth > 8 || files >= 128 {
			return false, fmt.Errorf("SSH include limit exceeded")
		}
		info, err := os.Stat(path)
		if err != nil {
			return false, err
		}
		if !info.Mode().IsRegular() {
			return false, fmt.Errorf("SSH configuration is not a regular file")
		}
		f, err := os.Open(path)
		if err != nil {
			return false, err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, (2<<20)-total+1))
		if err != nil {
			return false, err
		}
		files++
		total += int64(len(data))
		if total > 2<<20 {
			return false, fmt.Errorf("SSH configuration size limit exceeded")
		}
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		scanner.Buffer(make([]byte, 4096), 256<<10)
		for scanner.Scan() {
			line, _, _ := strings.Cut(scanner.Text(), "#")
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			i := strings.IndexFunc(line, func(r rune) bool { return unicode.IsSpace(r) || r == '=' })
			if i < 0 {
				continue
			}
			key := strings.ToLower(line[:i])
			value := strings.TrimSpace(line[i:])
			value = strings.TrimSpace(strings.TrimPrefix(value, "="))
			switch {
			case key == "match":
				return true, nil
			case key == "include":
				if strings.ContainsAny(value, "\"'") {
					return false, fmt.Errorf("quoted SSH include paths are unsupported in static mode")
				}
				for _, pattern := range strings.Fields(value) {
					if !filepath.IsAbs(pattern) {
						pattern = filepath.Join(base, pattern)
					}
					paths, err := filepath.Glob(pattern)
					if err != nil {
						return false, err
					}
					for _, child := range paths {
						stop, err := read(child, depth+1)
						if err != nil || stop {
							return stop, err
						}
					}
				}
			case sshKeys[key]:
				if _, exists := settings[key]; !exists {
					fields := strings.Fields(value)
					if len(fields) != 1 {
						return false, fmt.Errorf("invalid global SSH directive %s", key)
					}
					settings[key] = strings.ToLower(fields[0])
				}
			}
		}
		return false, scanner.Err()
	}
	_, err := read(root, 0)
	return settings, err
}
