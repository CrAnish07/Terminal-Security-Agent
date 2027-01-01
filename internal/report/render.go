package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Render writes a report in the requested format.
func Render(w io.Writer, r Report, format string) error {
	r = r.WithSummary()
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "markdown", "text":
		return renderHuman(w, r, format == "markdown")
	default:
		return fmt.Errorf("unknown report format %q", format)
	}
}

func renderHuman(w io.Writer, r Report, markdown bool) error {
	var b strings.Builder
	s := r.Summary
	if markdown {
		fmt.Fprintln(&b, "# Security audit")
		fmt.Fprintln(&b, "\n## Risk summary")
	} else {
		fmt.Fprintln(&b, "SECURITY AUDIT")
		fmt.Fprintln(&b, "\nRISK SUMMARY")
	}
	fmt.Fprintf(&b, "\nScope: %s\n", humanText(strings.Join(r.Scope, ", "), markdown))
	if markdown {
		fmt.Fprintf(&b, "\n- Risk: %s\n- Coverage: %s (%d/%d checks complete)\n", s.Risk, s.Coverage, s.Checks.Complete, s.Checks.Total)
	} else {
		fmt.Fprintf(&b, "Risk: %s\nCoverage: %s (%d/%d checks complete)\n", s.Risk, s.Coverage, s.Checks.Complete, s.Checks.Total)
	}
	prefix := ""
	if markdown {
		prefix = "- "
	}
	fmt.Fprintf(&b, "%sFindings: %d critical, %d high, %d medium, %d low, %d info, %d unknown\n", prefix,
		s.Severities.Critical, s.Severities.High, s.Severities.Medium, s.Severities.Low, s.Severities.Info, s.Severities.Unknown)
	fmt.Fprintln(&b, "\nRisk reflects the highest observed finding severity.")
	if markdown {
		fmt.Fprintln(&b, "\n## Check status")
	} else {
		fmt.Fprintln(&b, "\nCHECK STATUS")
	}
	for _, check := range r.Checks {
		fmt.Fprintf(&b, "- %s: %s\n", humanText(check.Name, markdown), humanText(check.Status, markdown))
		if check.Message != "" {
			fmt.Fprintf(&b, "  %s\n", humanText(check.Message, markdown))
		}
	}
	if markdown {
		fmt.Fprintln(&b, "\n## Prioritized findings")
	} else {
		fmt.Fprintln(&b, "\nPRIORITIZED FINDINGS")
	}
	if len(s.PrioritizedFindings) == 0 {
		fmt.Fprintln(&b, "No findings were reported.")
	}
	for i, finding := range s.PrioritizedFindings {
		title := humanText(finding.Title, markdown)
		if markdown {
			title = "**" + title + "**"
		}
		fmt.Fprintf(&b, "\n%d. %s [%s] (%s)\n", i+1, title, strings.ToUpper(finding.Severity), humanText(finding.Check, markdown))
		indent := "   "
		if markdown {
			indent = strings.Repeat(" ", len(strconv.Itoa(i+1))+2)
		}
		fmt.Fprintf(&b, "%sEvidence: %s\n\n%sRecommendation: %s\n", indent,
			humanText(finding.Evidence, markdown), indent, humanText(finding.Recommendation, markdown))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func humanText(s string, markdown bool) string {
	s = strings.Join(strings.Fields(s), " ")
	if markdown {
		s = strings.NewReplacer("\\", "\\\\", "`", "\\`", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "<", "&lt;", ">", "&gt;").Replace(s)
	}
	return s
}
