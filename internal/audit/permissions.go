package audit

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/CrAnish07/Terminal-Security-Agent/internal/executor"
	"github.com/CrAnish07/Terminal-Security-Agent/internal/report"
)

type permissionTarget struct {
	path string
	// private files should have no group or other access.
	private bool
	// restricted files may be readable by a trusted group.
	restricted bool
}

func checkPermissions(ctx context.Context, _ executor.Runner) report.CheckResult {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return failedCheck("permissions", fmt.Errorf("%w: Linux or macOS required", executor.ErrUnavailable))
	}
	targets := []permissionTarget{
		{path: "/etc/passwd"},
		{path: "/etc/group"},
		{path: "/etc/sudoers"},
		{path: "/etc/sudoers.d"},
		{path: "/etc/ssh"},
		{path: "/etc/ssh/sshd_config"},
		{path: "/etc/ssh/sshd_config.d"},
	}
	if runtime.GOOS == "linux" {
		targets = append(targets, permissionTarget{path: "/etc/shadow", restricted: true},
			permissionTarget{path: "/etc/gshadow", restricted: true})
	} else {
		targets = append(targets, permissionTarget{path: "/etc/master.passwd", private: true})
	}
	keys, err := filepath.Glob("/etc/ssh/ssh_host_*_key")
	if err != nil {
		return failedCheck("permissions", err)
	}
	if len(keys) > 128 {
		return failedCheck("permissions", fmt.Errorf("SSH host key count exceeds inspection limit"))
	}
	for _, key := range keys {
		targets = append(targets, permissionTarget{path: key, private: true})
	}
	// Inspect immediate drop-in entries without traversing their contents.
	var directoryErrors []string
	for _, dir := range []string{"/etc/sudoers.d", "/etc/ssh/sshd_config.d"} {
		info, err := os.Lstat(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			directoryErrors = append(directoryErrors, dir)
			continue
		}
		if !info.IsDir() {
			continue
		}
		f, err := os.Open(dir)
		if err != nil {
			directoryErrors = append(directoryErrors, dir)
			continue
		}
		names, err := f.Readdirnames(257)
		f.Close()
		if (err != nil && err != io.EOF) || len(names) > 256 {
			directoryErrors = append(directoryErrors, dir)
			continue
		}
		for _, name := range names {
			targets = append(targets, permissionTarget{path: filepath.Join(dir, name)})
		}
	}
	result := inspectPermissions(ctx, targets, os.Lstat)
	if len(directoryErrors) > 0 {
		result.Status = report.StatusError
		result.Message += " Could not enumerate drop-in directories: " + strings.Join(directoryErrors, ", ") + "."
	}
	return result
}

func inspectPermissions(ctx context.Context, targets []permissionTarget, stat func(string) (os.FileInfo, error)) report.CheckResult {
	result := report.CheckResult{Name: "permissions", Status: report.StatusComplete, Findings: []report.Finding{}}
	checked, missing := 0, 0
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return failedCheck("permissions", err)
		}
		info, err := stat(target.path)
		if os.IsNotExist(err) {
			missing++
			continue
		}
		if err != nil {
			result.Status = report.StatusError
			result.Message = fmt.Sprintf("Could not inspect %s: %v", target.path, err)
			continue
		}
		checked++
		mode := info.Mode()
		evidence := fmt.Sprintf("%s (%04o)", target.path, mode.Perm())
		add := func(title, severity, recommendation string) {
			result.Findings = append(result.Findings, report.Finding{
				Title: title, Severity: severity, Evidence: evidence, Recommendation: recommendation,
			})
		}
		if mode&os.ModeSymlink != 0 {
			add("Sensitive path is a symbolic link", "info", "Review the link and target ownership and permissions. The target was not inspected.")
			continue
		}
		if !mode.IsRegular() && !mode.IsDir() {
			add("Unexpected file type at sensitive path", "medium", "Review the file type and expected location.")
			continue
		}
		if uid, ok := ownerUID(info); ok && uid != 0 {
			add("Sensitive path is not owned by root", "medium", fmt.Sprintf("Verify the owner (UID %d) is appropriate for this system.", uid))
		}
		if mode.Perm()&0002 != 0 {
			add("Sensitive path is writable by everyone", "high", "Review access and remove unnecessary write permissions.")
		} else if mode.Perm()&0020 != 0 {
			add("Sensitive path is group writable", "medium", "Verify group membership and remove unnecessary write permissions.")
		}
		if mode.IsRegular() && target.private && mode.Perm()&0077 != 0 {
			add("Private file has group or other permissions", "high", "Review access and restrict the file to its authorized owner.")
		} else if mode.IsRegular() && target.restricted && mode.Perm()&0007 != 0 {
			add("Restricted file has permissions for others", "high", "Review and restrict access to authorized users and groups.")
		}
	}
	if result.Message == "" {
		result.Message = fmt.Sprintf("Inspected %d configured paths; %d absent. File contents were not read.", checked, missing)
	}
	return result
}
