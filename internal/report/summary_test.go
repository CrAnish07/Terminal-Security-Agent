package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestSummaryPrioritizesAndCounts(t *testing.T) {
	r := Report{Checks: []CheckResult{
		{Name: "b", Status: StatusComplete, Findings: []Finding{
			{Title: "Info", Severity: "informational"},
			{Title: "High B", Severity: "HIGH"},
			{Title: "Unrated", Severity: "unexpected"},
		}},
		{Name: "a", Status: StatusSkipped, Findings: []Finding{
			{Title: "High A", Severity: "high"},
			{Title: "Medium", Severity: "medium"},
		}},
		{Name: "c", Status: StatusError},
	}}
	s := r.WithSummary().Summary
	if s.Risk != "high" || s.Coverage != "incomplete" || s.Checks != (CheckCounts{Total: 3, Complete: 1, Skipped: 1, Error: 1}) {
		t.Fatalf("unexpected summary: %+v", s)
	}
	if s.Severities != (SeverityCounts{High: 2, Medium: 1, Info: 1, Unknown: 1}) {
		t.Fatalf("unexpected counts: %+v", s.Severities)
	}
	want := []string{"High A", "High B", "Medium", "Unrated", "Info"}
	for i, title := range want {
		if s.PrioritizedFindings[i].Title != title {
			t.Fatalf("order: %+v", s.PrioritizedFindings)
		}
	}
	if r.Checks[0].Findings[1].Severity != "HIGH" {
		t.Fatal("summary mutated original findings")
	}
}

func TestSummaryRiskWithoutFindings(t *testing.T) {
	for _, tc := range []struct {
		checks         []CheckResult
		risk, coverage string
	}{
		{nil, "unknown", "incomplete"},
		{[]CheckResult{{Status: StatusSkipped}}, "unknown", "incomplete"},
		{[]CheckResult{{Status: StatusComplete}}, "none", "complete"},
		{[]CheckResult{{Status: StatusComplete, Findings: []Finding{{Severity: "info"}}}}, "informational", "complete"},
		{[]CheckResult{{Status: StatusComplete, Findings: []Finding{{Severity: "invalid"}}}}, "unknown", "complete"},
	} {
		s := summarize(tc.checks)
		if s.Risk != tc.risk || s.Coverage != tc.coverage {
			t.Errorf("got %+v", s)
		}
	}
}

func TestHumanAndJSONSummary(t *testing.T) {
	r := Report{Scope: []string{"test"}, Checks: []CheckResult{
		{Name: "test", Status: StatusComplete, Findings: []Finding{
			{Title: "Info", Severity: "info", Evidence: "*:22", Recommendation: "Review"},
			{Title: "High", Severity: "high", Evidence: "sample", Recommendation: "Fix"},
		}},
	}}
	for _, format := range []string{"text", "markdown", "json"} {
		var out bytes.Buffer
		if err := Render(&out, r, format); err != nil {
			t.Fatal(err)
		}
		if format == "json" {
			var decoded Report
			if err := json.Unmarshal(out.Bytes(), &decoded); err != nil || decoded.Summary.Risk != "high" || len(decoded.Summary.PrioritizedFindings) != 2 {
				t.Fatalf("invalid JSON summary: %s, %v", out.String(), err)
			}
		} else {
			text := out.String()
			if !strings.Contains(text, "Risk: high") || strings.Index(text, "High") >= strings.Index(text, "Info") || !strings.Contains(text, "Recommendation: Fix") {
				t.Fatalf("unexpected %s report: %s", format, text)
			}
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestRenderWriteFailure(t *testing.T) {
	for _, format := range []string{"text", "markdown", "json"} {
		if err := Render(failingWriter{}, Report{}, format); err == nil {
			t.Errorf("%s: expected write error", format)
		}
	}
}
