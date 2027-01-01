package report

import (
	"sort"
	"strings"
)

// Summary describes observed findings and the coverage of the requested checks.
type Summary struct {
	Risk                string               `json:"risk"`
	Coverage            string               `json:"coverage"`
	Checks              CheckCounts          `json:"checks"`
	Severities          SeverityCounts       `json:"severities"`
	PrioritizedFindings []PrioritizedFinding `json:"prioritized_findings"`
}

type CheckCounts struct {
	Total    int `json:"total"`
	Complete int `json:"complete"`
	Skipped  int `json:"skipped"`
	Error    int `json:"error"`
	Unknown  int `json:"unknown"`
}

type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Unknown  int `json:"unknown"`
}

// PrioritizedFinding identifies the check that produced a finding.
type PrioritizedFinding struct {
	Check string `json:"check"`
	Finding
}

// WithSummary recomputes the summary from the checks.
func (r Report) WithSummary() Report {
	r.Summary = summarize(r.Checks)
	return r
}

func severityRank(severity string) (string, int) {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "critical", 5
	case "high":
		return "high", 4
	case "medium":
		return "medium", 3
	case "low":
		return "low", 2
	case "info", "informational":
		return "info", 0
	default:
		return "unknown", 1
	}
}

func summarize(checks []CheckResult) Summary {
	s := Summary{
		Risk: "none", Coverage: "complete",
		Checks:              CheckCounts{Total: len(checks)},
		PrioritizedFindings: []PrioritizedFinding{},
	}
	for _, check := range checks {
		switch check.Status {
		case StatusComplete:
			s.Checks.Complete++
		case StatusSkipped:
			s.Checks.Skipped++
		case StatusError:
			s.Checks.Error++
		default:
			s.Checks.Unknown++
		}
		for _, finding := range check.Findings {
			severity, _ := severityRank(finding.Severity)
			finding.Severity = severity
			switch severity {
			case "critical":
				s.Severities.Critical++
			case "high":
				s.Severities.High++
			case "medium":
				s.Severities.Medium++
			case "low":
				s.Severities.Low++
			case "info":
				s.Severities.Info++
			default:
				s.Severities.Unknown++
			}
			s.PrioritizedFindings = append(s.PrioritizedFindings, PrioritizedFinding{Check: check.Name, Finding: finding})
		}
	}
	sort.SliceStable(s.PrioritizedFindings, func(i, j int) bool {
		a, b := s.PrioritizedFindings[i], s.PrioritizedFindings[j]
		_, ar := severityRank(a.Severity)
		_, br := severityRank(b.Severity)
		if ar != br {
			return ar > br
		}
		if a.Check != b.Check {
			return a.Check < b.Check
		}
		if a.Title != b.Title {
			return a.Title < b.Title
		}
		return a.Evidence < b.Evidence
	})
	if len(checks) == 0 || s.Checks.Complete != s.Checks.Total {
		s.Coverage = "incomplete"
	}
	if len(s.PrioritizedFindings) > 0 {
		top := s.PrioritizedFindings[0].Severity
		if top == "info" {
			s.Risk = "informational"
		} else {
			s.Risk = top
		}
	} else if s.Coverage == "incomplete" {
		s.Risk = "unknown"
	}
	return s
}
