package service

import (
	"beagle/beagle"
	"beagle/beagle/sbom"
	"html/template"
)

// OfferingsPageData holds the data for the offerings page.
type OfferingsPageData struct {
	Offerings                     map[string]sbom.Product
	OfferingsToBeagleResults      map[sbom.GeneratedProductId][]*beagle.BeagleResult
	OfferingSourcesWithDuplicates map[sbom.FromEnum]int
	SortedOfferingNames           []string
	NumberOfRepositoriesCovered   int
}

// ResultPageData holds the data for the result page.
type ResultPageData struct {
	PrettyName              string
	WorkflowLogs            []string
	PreviousFilterQueries   []string
	FilterResults           map[string][]string
	QueriesHelp             map[string]template.HTML
	Result                  *beagle.BeagleResult
	BucketedResults         beagle.ResultsQueryBuckets
	FilteredBucketedResults beagle.ResultsQueryBuckets
	VsCodeEnabled           bool
}

// ScanResultSummary provides a high-level overview of a single scan result.
type ScanResultSummary struct {
	ID                     string         `json:"id"`
	PrettyName             string         `json:"pretty_name"`
	FindingCountBySeverity map[string]int `json:"finding_count_by_severity"`
	FindingCountByRuleId   map[string]int `json:"finding_count_by_rule_id"`
	Repo                   string         `json:"repo"`
	Type                   string         `json:"type"`
}

// Finding represents a single finding (a potential vulnerability or issue).
type Finding struct {
	ResultID    string   `json:"result_id"`
	RuleID      string   `json:"rule_id"`
	Description string   `json:"description"`
	Severity    string   `json:"severity"`
	Location    Location `json:"location"`
}

// Location contains the precise coordinates of the finding.
type Location struct {
	FilePath  string `json:"file_path"`
	StartLine int    `json:"start_line"`
	Snippet   string `json:"snippet"`
}

// ScanResultDetails contains the summary and a full list of its findings.
type ScanResultDetails struct {
	Summary  ScanResultSummary `json:"summary"`
	Findings []Finding         `json:"findings"`
}

// Rule provides metadata about a specific rule.
type Rule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
}
