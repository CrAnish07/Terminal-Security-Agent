package report

import (
	"bytes"
	"strings"
	"testing"
)

func TestRender(t *testing.T) {
	r := Report{Scope: []string{"listeners"}, Checks: []CheckResult{{
		Name: "listeners", Status: StatusComplete,
		Findings: []Finding{{Title: "Wildcard", Severity: "info", Evidence: "tcp *:80", Recommendation: "Review"}},
	}}}
	for _, format := range []string{"json", "markdown"} {
		var out bytes.Buffer
		if err := Render(&out, r, format); err != nil || !strings.Contains(out.String(), "Wildcard") {
			t.Fatalf("%s: %q, %v", format, out.String(), err)
		}
	}
	if err := Render(&bytes.Buffer{}, r, "unknown"); err == nil {
		t.Fatal("expected unknown format error")
	}
}
