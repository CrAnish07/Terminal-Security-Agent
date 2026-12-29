// Package report defines the data returned by security audits.
package report

// Report contains the scope and results of an audit.
type Report struct {
	Scope  []string      `json:"scope"`
	Checks []CheckResult `json:"checks"`
}

// CheckResult records whether a check completed and what it found.
type CheckResult struct {
	Name     string    `json:"name"`
	Status   string    `json:"status"`
	Message  string    `json:"message,omitempty"`
	Findings []Finding `json:"findings"`
}

// Finding describes an observation and its supporting evidence.
type Finding struct {
	Title          string `json:"title"`
	Severity       string `json:"severity"`
	Evidence       string `json:"evidence"`
	Recommendation string `json:"recommendation"`
}
