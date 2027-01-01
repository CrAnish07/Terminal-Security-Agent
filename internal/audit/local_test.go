package audit

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/CrAnish07/Terminal-Security-Agent/internal/report"
)

func TestAccountChecks(t *testing.T) {
	accounts, err := parsePasswd("root:x:0:0:root:/root:/bin/sh\nother::0:0::/:/bin/sh\nalice:x:1000:1000::/:/bin/sh\nbob:x:1000:1000::/:/bin/sh\n")
	if err != nil {
		t.Fatal(err)
	}
	r := assessAccounts(accounts, "/etc/passwd")
	if r.Status != report.StatusComplete || len(r.Findings) != 3 {
		t.Fatalf("unexpected findings: %+v", r)
	}
	if strings.Contains(r.Findings[0].Evidence, ":") {
		t.Fatal("account evidence should contain names only")
	}
	for _, data := range []string{"", "bad record", "root:x:no:0::/:/bin/sh"} {
		if _, err := parsePasswd(data); err == nil {
			t.Errorf("expected rejection of %q", data)
		}
	}
}

func TestDSCLAccounts(t *testing.T) {
	accounts, err := parseDSCL("root 0\nnobody -2\nadmin 501\n")
	if err != nil || len(accounts) != 3 || accounts[1].uid != -2 {
		t.Fatalf("got %+v, %v", accounts, err)
	}
	if _, err := parseDSCL("bad invalid"); err == nil {
		t.Fatal("expected invalid UID error")
	}
}

func TestPermissionInspection(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("Unix permissions")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, 0666); err != nil {
		t.Fatal(err)
	}
	r := inspectPermissions(context.Background(), []permissionTarget{{path: key, private: true}, {path: filepath.Join(dir, "missing")}}, os.Lstat)
	if r.Status != report.StatusComplete || len(r.Findings) < 2 || !strings.Contains(r.Message, "1 absent") {
		t.Fatalf("unexpected result: %+v", r)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	r = inspectPermissions(context.Background(), []permissionTarget{{path: link, private: true}}, os.Lstat)
	if len(r.Findings) != 1 || !strings.Contains(r.Findings[0].Title, "symbolic link") {
		t.Fatalf("expected link-only finding: %+v", r)
	}
}

func TestPermissionCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := inspectPermissions(ctx, []permissionTarget{{path: "/unused"}}, os.Lstat)
	if r.Status != report.StatusError {
		t.Fatalf("got %+v", r)
	}
}
