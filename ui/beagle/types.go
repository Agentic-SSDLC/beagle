package beagle

import "github.com/securego/gosec/v2/report/sarif"
import "beagle/beagle/sbom"

type Metadata struct {
	Type            string `json:"type"`
	Identifier      string `json:"identifier"`
	RepoUrl         string `json:"repo_url"`
	VersionTag      string `json:"version_tag"`
	VersionCommitId string `json:"version_commit_id"`
	BuiltAt         string `json:"built_at"`
	PrettyName      string `json:"pretty_name"`
	Language        string `json:"language"`
}

type ResultMetrics struct {
	QueryResultsRuleIdCount map[string]int    // Key: RuleId. Value: Count
	QueryResultsSeverity    map[string]int    // Key: Severity (lowercase). Value: Count
	RuleToLevel             map[string]string // Key: RuleId. Value: severity (lowercase)
	LinesOfCode             uint64
}

type BeagleResult struct {
	BasePath     string
	Metadata     Metadata
	sarifReport  sarif.Report
	Metrics      ResultMetrics
	SbomProducts []sbom.Product
}
