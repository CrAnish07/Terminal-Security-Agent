package audit

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/CrAnish07/Terminal-Security-Agent/internal/executor"
	"github.com/CrAnish07/Terminal-Security-Agent/internal/report"
)

type localAccount struct {
	name          string
	uid           int64
	emptyPassword bool
}

func checkAccounts(ctx context.Context, runner executor.Runner) report.CheckResult {
	if err := ctx.Err(); err != nil {
		return failedCheck("accounts", err)
	}
	var accounts []localAccount
	var err error
	var source string
	switch runtime.GOOS {
	case "linux":
		source = "/etc/passwd"
		var data []byte
		data, err = readPasswd()
		if err == nil {
			accounts, err = parsePasswd(string(data))
		}
	case "darwin":
		source = "local Directory Services"
		var out executor.Output
		out, err = runner.Run(ctx, executor.ListAccounts)
		if err == nil {
			if out.Format != executor.FormatDSCL {
				err = fmt.Errorf("unexpected account output format %q", out.Format)
			} else {
				accounts, err = parseDSCL(string(out.Data))
			}
		}
	default:
		err = fmt.Errorf("%w: Linux or macOS required", executor.ErrUnavailable)
	}
	if err != nil {
		return failedCheck("accounts", err)
	}
	return assessAccounts(accounts, source)
}

func readPasswd() ([]byte, error) {
	const limit = 2 << 20
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("account database is not a readable regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("account database exceeds size limit")
	}
	return data, nil
}

func validAccountName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("._-$", r)) {
			return false
		}
	}
	return true
}

func parsePasswd(data string) ([]localAccount, error) {
	var accounts []localAccount
	for _, line := range strings.Split(data, "\n") {
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+:") || strings.HasPrefix(line, "-:") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 7 || !validAccountName(fields[0]) {
			return nil, fmt.Errorf("malformed local account record")
		}
		uid, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || uid < 0 {
			return nil, fmt.Errorf("invalid local account UID")
		}
		accounts = append(accounts, localAccount{name: fields[0], uid: uid, emptyPassword: fields[1] == ""})
	}
	if len(accounts) == 0 {
		return nil, fmt.Errorf("local account database is empty")
	}
	return accounts, nil
}

func parseDSCL(data string) ([]localAccount, error) {
	var accounts []localAccount
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 || !validAccountName(fields[0]) {
			return nil, fmt.Errorf("malformed local directory account record")
		}
		uid, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid local directory account UID")
		}
		accounts = append(accounts, localAccount{name: fields[0], uid: uid})
	}
	if len(accounts) == 0 {
		return nil, fmt.Errorf("local account database is empty")
	}
	return accounts, nil
}

func assessAccounts(accounts []localAccount, source string) report.CheckResult {
	result := report.CheckResult{
		Name: "accounts", Status: report.StatusComplete, Findings: []report.Finding{},
		Message: fmt.Sprintf("Reviewed %d accounts from %s. Remote directory accounts and password hashes were not assessed.", len(accounts), source),
	}
	byUID := make(map[int64][]string)
	for _, account := range accounts {
		byUID[account.uid] = append(byUID[account.uid], account.name)
		if account.name == "root" && account.uid != 0 {
			result.Findings = append(result.Findings, report.Finding{
				Title: "Root account has a nonzero UID", Severity: "high", Evidence: fmt.Sprintf("root: UID %d", account.uid),
				Recommendation: "Review the local root account identity and restore the expected UID through authorized administration.",
			})
		}
		if account.uid == 0 && account.name != "root" {
			result.Findings = append(result.Findings, report.Finding{
				Title: "Additional UID 0 account", Severity: "high", Evidence: account.name,
				Recommendation: "Verify that this account requires root privileges and remove unnecessary UID 0 assignments.",
			})
		}
		if account.emptyPassword {
			result.Findings = append(result.Findings, report.Finding{
				Title: "Empty password field in local account database", Severity: "high", Evidence: account.name,
				Recommendation: "Review the account and authentication policy. Lock the account or set an appropriate password if needed.",
			})
		}
	}
	var duplicates []int64
	for uid, names := range byUID {
		if len(names) > 1 && uid != 0 {
			duplicates = append(duplicates, uid)
		}
	}
	sort.Slice(duplicates, func(i, j int) bool { return duplicates[i] < duplicates[j] })
	for _, uid := range duplicates {
		names := byUID[uid]
		sort.Strings(names)
		result.Findings = append(result.Findings, report.Finding{
			Title: "Multiple accounts share a UID", Severity: "info",
			Evidence:       fmt.Sprintf("UID %d: %s", uid, strings.Join(names, ", ")),
			Recommendation: "Verify that the shared identity is intentional and appropriate.",
		})
	}
	return result
}
