// Package report defines the data returned by security audits.
package report

// Report contains the scope and results of an audit.
type Report struct {
	Scope   []string      `json:"scope"`
	Checks  []CheckResult `json:"checks"`
	Summary Summary       `json:"summary"`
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

const (
	StatusComplete = "complete"
	StatusSkipped  = "skipped"
	StatusError    = "error"
)

// Successful reports have completed every requested check.
func (r Report) Successful() bool {
	for _, check := range r.Checks {
		if check.Status != StatusComplete {
			return false
		}
	}
	return len(r.Checks) > 0
}
