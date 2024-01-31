package beagle

import (
	"archive/zip"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/securego/gosec/v2/report/sarif"
)

const (
	BeagleIndicatorRuleIdPrefix = "go/beagle-queries-indicator/"
	BeaglePathQueryRuleIdPrefix = "go/beagle-path-queries/"

	FilterFilename = "Filename"
	FilterRuleId   = "ruleId"

	TypeOperator = "operator"
	TypeRpm      = "rpm"
)

func loadBeagleResultMetadata(metadataPath string) (om Metadata, err error) {
	mdpf, err := os.Open(metadataPath)
	if err != nil {
		return om, err
	}

	metadataContent, err := io.ReadAll(mdpf)
	if err != nil {
		return om, err
	}

	if err = json.Unmarshal(metadataContent, &om); err != nil {
		return om, err
	}

	return om, nil
}

func (br *BeagleResult) CopySarifToDir(targetDir string) error {
	data, err := os.ReadFile(filepath.Join(br.BasePath, "result.sarif"))
	if err != nil {
		return err
	}

	if err = os.WriteFile(filepath.Join(targetDir, "result.sarif"), data, 0644); err != nil {
		return err
	}

	return nil
}

func splitPathToComponents(path string) []string {
	dir, last := filepath.Split(path)
	if dir == "" {
		return []string{last}
	}
	return append(splitPathToComponents(filepath.Clean(dir)), last)
}

func (br *BeagleResult) ExtractSourceFileToDir(targetDir string) error {
	codeqlDatabasePath := filepath.Join(br.BasePath, "database.zip")
	db, err := zip.OpenReader(codeqlDatabasePath)
	defer db.Close()
	if err != nil {
		return fmt.Errorf("could not unzip codeql database: %s", err)
	}

	extractedSrcZip := ""

	for _, srcZipFile := range db.File {
		if srcZipFile.Name == filepath.Join(br.Metadata.PrettyName, "src.zip") {
			tempDir, err := os.MkdirTemp("", br.Metadata.PrettyName+"-*.src")
			if err != nil {
				return err
			}
			defer os.RemoveAll(tempDir)

			rc, err := srcZipFile.Open()
			if err != nil {
				return err
			}
			defer rc.Close()

			srcF, err := os.OpenFile(filepath.Join(tempDir, "src.zip"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, srcZipFile.Mode())
			if err != nil {
				return err
			}
			defer srcF.Close()

			_, err = io.Copy(srcF, rc)
			if err != nil {
				return err
			}
			extractedSrcZip = srcF.Name()

			break
		}
	}

	if extractedSrcZip == "" {
		return fmt.Errorf("Failed to extract src.zip from codeql database " + codeqlDatabasePath)
	}

	extractedSrcZipFile, err := zip.OpenReader(extractedSrcZip)
	if err != nil {
		return err
	}

	extractAndWriteFile := func(f *zip.File) error {
		rc, err := f.Open()
		if err != nil {
			return err
		}
		defer func() {
			if err := rc.Close(); err != nil {
				panic(err)
			}
		}()

		path := filepath.Join(targetDir, f.Name)

		// Check for ZipSlip (Directory traversal)
		if !strings.HasPrefix(path, filepath.Clean(targetDir)+string(os.PathSeparator)) {
			return fmt.Errorf("illegal file path: %s", path)
		}

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(path, f.Mode()); err != nil {
				return err
			}

		} else {
			if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				return err
			}

			ff, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode())
			if err != nil {
				return err
			}
			defer ff.Close()

			if _, err = io.Copy(ff, rc); err != nil {
				return err
			}
		}
		return nil
	}

	// This file is a source file referenced in the Sarif report
	// Get the contents of this file (we will need to show parts of it at some point)
	for _, srcFile := range extractedSrcZipFile.File {
		srcFile.Name = filepath.Join(splitPathToComponents(srcFile.Name)[2:]...)

		if srcFile.Name != "" {
			if err := extractAndWriteFile(srcFile); err != nil {
				return err
			}
		}
	}

	return nil
}

func loadSarifFile(sarifPath string) (report sarif.Report, err error) {
	f, err := os.Open(sarifPath)
	if err != nil {
		return report, err
	}
	defer f.Close()

	fc, err := io.ReadAll(f)
	if err != nil {
		return report, err
	}

	if err = json.Unmarshal(fc, &report); err != nil {
		return report, err
	}

	return report, nil
}

func isRuleIdIgnored(ruleId string) bool {
	return strings.HasSuffix(ruleId, "/summary/lines-of-code") ||
		strings.HasSuffix(ruleId, "/summary/lines-of-user-code") ||
		strings.HasPrefix(ruleId, "cpp/telemetry/")
}

func (br *BeagleResult) computeMetrics() {
	br.Metrics.RuleToLevel = make(map[string]string)
	numResultsForRuns := 0

	// fill rule to level map
	for _, run := range br.sarifReport.Runs {
		for _, rule := range run.Tool.Driver.Rules {
			if isRuleIdIgnored(rule.ID) {
				continue
			}

			severity, ok := (*rule.Properties)["problem.severity"]
			if !ok {
				severity = (*rule.Properties)["severity"]
				if severity == nil {
					log.Printf("Severity for ruleId %s could not be determined for result %s", rule.ID, br.Metadata.PrettyName)
					severity = "undefined"
				}
			}
			br.Metrics.RuleToLevel[rule.ID] = severity.(string)
		}

		numResultsForRuns += len(run.Results)
	}

	if numResultsForRuns == 0 {
		log.Printf("No results found for result %s, this is strange!", br.Metadata.PrettyName)
	}

	br.Metrics.QueryResultsRuleIdCount = make(map[string]int)
	br.Metrics.QueryResultsSeverity = make(map[string]int)

	// Compute for each result
	for _, run := range br.sarifReport.Runs {
		for _, result := range run.Results {
			br.Metrics.QueryResultsRuleIdCount[result.RuleID] += 1
			br.Metrics.QueryResultsSeverity[br.Metrics.RuleToLevel[result.RuleID]] += 1
		}

		// Get the number of lines of codes from the properties
		if metricResultsInterface, ok := (*run.Properties)["metricResults"]; ok {
			metricResults, ok := metricResultsInterface.([]interface{})
			if !ok {
				log.Fatalf("Failed to convert run.Properties['metricResults'] to []map[string]interface{} for result %s", br.Metadata.PrettyName)
			}
			for k, metricResultInterface := range metricResults {
				metricResult, ok := metricResultInterface.(map[string]interface{})
				if !ok {
					log.Fatalf("Failed to convert run.Properties['metricResults'][%d] to map[string]interface{} for result %s", k, br.Metadata.PrettyName)
				}

				ruleIdInterface, ok := metricResult["ruleId"]
				if !ok {
					log.Fatalf("Failed to convert run.Properties['metricResults'][%d]['ruleId'] to a string for result %s", k, br.Metadata.PrettyName)
				}
				if ruleId, ok := ruleIdInterface.(string); ok && strings.HasSuffix(ruleId, "/summary/lines-of-code") {
					br.Metrics.LinesOfCode += uint64(metricResult["value"].(float64))
				}
			}
		}
	}
}

func NewBeagleResult(basePath string) (*BeagleResult, error) {
	var err error
	br := BeagleResult{BasePath: basePath}
	br.Metadata, err = loadBeagleResultMetadata(filepath.Join(basePath, "metadata.json"))
	if err != nil {
		return nil, err
	}

	br.sarifReport, err = loadSarifFile(filepath.Join(basePath, "result.sarif"))
	if err != nil {
		return nil, err
	}

	br.computeMetrics()

	return &br, nil
}

type ResultsQueryBuckets struct {
	BeagleIndicators  map[string][]*sarif.Result
	BeaglePathQueries map[string][]*sarif.Result
	Other             map[string][]*sarif.Result
}

// GetBucketedQueryResults Returns the filtered bucketed results. Set `filterQueries=nil` to return all.
func (br *BeagleResult) GetBucketedQueryResults(filterRuleId []string) ResultsQueryBuckets {
	bucket := ResultsQueryBuckets{
		BeagleIndicators:  make(map[string][]*sarif.Result),
		BeaglePathQueries: make(map[string][]*sarif.Result),
		Other:             make(map[string][]*sarif.Result),
	}

	for _, run := range br.sarifReport.Runs {
		for _, result := range run.Results {
			ruleId := result.RuleID

			if len(filterRuleId) == 0 || slices.Contains(filterRuleId, ruleId) {
				switch {
				case strings.HasPrefix(ruleId, BeagleIndicatorRuleIdPrefix):
					bucket.BeagleIndicators[ruleId] = append(bucket.BeagleIndicators[ruleId], result)
				case strings.HasPrefix(ruleId, BeaglePathQueryRuleIdPrefix):
					bucket.BeaglePathQueries[ruleId] = append(bucket.BeaglePathQueries[ruleId], result)
				default:
					bucket.Other[ruleId] = append(bucket.Other[ruleId], result)
				}
			}
		}
	}

	return bucket
}

type RuleDescription struct {
	ShortDescription string
	FullDescription  string
	Severity         string
}

func textOrEmptyString(mfs *sarif.MultiformatMessageString) string {
	if mfs != nil {
		return mfs.Text
	}
	return ""
}

func getRuleSeverity(genericProperties *sarif.PropertyBag) string {
	if severity, ok := (*genericProperties)["problem.severity"].(string); ok {
		return severity
	} else if severity, ok = (*genericProperties)["severity"].(string); ok {
		return severity
	}

	return ""
}

func (br *BeagleResult) GetRuleDescriptionFromId(ruleId string) RuleDescription {
	for _, run := range br.sarifReport.Runs {
		for _, rule := range run.Tool.Driver.Rules {
			if rule.ID == ruleId {
				// For some reason, some rules don't have (Short|Full)Description defined which makes for a very unclear error in template processing.
				return RuleDescription{
					ShortDescription: textOrEmptyString(rule.ShortDescription),
					FullDescription:  textOrEmptyString(rule.FullDescription),
					Severity:         getRuleSeverity(rule.Properties),
				}
			}
		}
	}

	return RuleDescription{}
}

/* Ok ok, this is super-duper ugly and breaks the design I intended...
 * But we actually need to return it for MCP because why do the parsing/filtering logic ourselves when LLMs can
 * aggregate all of the necessary info!
 */
func (br *BeagleResult) GetSarif() sarif.Report {
	return br.sarifReport
}

func (br *BeagleResult) FillRuleIdsMap(rulesId *map[string]bool) {
	for _, run := range br.sarifReport.Runs {
		for _, rule := range run.Tool.Driver.Rules {
			(*rulesId)[rule.ID] = true
		}
	}
}

type SarifResultVisitFunc func(result sarif.Result) error

func (br *BeagleResult) SarifResultVisit(f SarifResultVisitFunc) error {
	for _, run := range br.sarifReport.Runs {
		for _, result := range run.Results {
			if err := f(*result); err != nil {
				return err
			}
		}
	}

	return nil
}

func ExtractLocations(message string) [][]string {
	markdownRegex := regexp.MustCompile(`\[([^][]+)]\(([0-9]+)\)`) // Of the form: [foo](1) [bar()](2) ...
	return markdownRegex.FindAllStringSubmatch(message, -1)
}

type WrappedLocation struct {
	Text     string
	SafeText string // The 'value' attribute in a 'select' HTML tag cannot contain spaces, but some of our results do... so we need to encode them (see encodeText())
	Index    int
	locId    int
	Enabled  bool
}

func encodeText(text string) string {
	return hex.EncodeToString([]byte(text))
}

func ResultResolveLocations(result *sarif.Result, filterResults map[string][]string) (map[string][]WrappedLocation, []int) {
	// TODO: This is awful, surely there must be a cleaner way of doing this!
	/*
	 * This function gets called with a nil filterResults when we want to have all references to things.
	 * It also gets called with an empty filterResults when a GET request wants to render the results.
	 * It also gets called with an actual filterResults when a POST request wants to filter a specific rule.
	 * It also is a bloody mess (mostly because a result message text can contain several lines, and we need to filter out those...)
	 */

	res := make(map[string][]WrappedLocation)
	messageParts := strings.Split(result.Message.Text, "\n")
	enabledEntries := make([]int, 0, len(messageParts))

	// This bit decides if we should apply filter in the first place
	r, ok := filterResults[FilterRuleId]
	emptyFilterResultOrNotTargetRule := len(filterResults) == 0 || (ok && len(r) > 0 && r[0] != result.RuleID)

	// In case of "multiple results", the relatedLocation id is greater than the number of "slots" displayed.
	// This is a massive pain we solve by instead extracting the text from the markdown url and using the extracted index of that token instead of relying on the relatedLocation.Id
	for entryIndex, entry := range messageParts {
		extractedLocations := ExtractLocations(entry)
		entryLocationsAllEnabled := true

		for i, extractedLocation := range extractedLocations {
			locIdStr := fmt.Sprintf("relatedLocation#%d", i+1)

			if _, ok := res[locIdStr]; !ok {
				res[locIdStr] = make([]WrappedLocation, 0)
			}

			locId, _ := strconv.Atoi(extractedLocation[2])
			text := extractedLocation[1]
			safeText := encodeText(text)
			enabled := emptyFilterResultOrNotTargetRule || slices.Contains(filterResults[locIdStr], safeText)
			res[locIdStr] = append(res[locIdStr], WrappedLocation{
				Index:    i,
				locId:    locId,
				Text:     text,
				SafeText: safeText,
				Enabled:  enabled,
			})
			entryLocationsAllEnabled = entryLocationsAllEnabled && enabled
		}

		if entryLocationsAllEnabled {
			enabledEntries = append(enabledEntries, entryIndex)
		}
	}

	// This bit deals with filenames
	res[FilterFilename] = make([]WrappedLocation, 0, len(result.Locations))

	for _, loc := range result.Locations {
		path := loc.PhysicalLocation.ArtifactLocation.URI

		if !slices.ContainsFunc(res[FilterFilename], func(wLoc WrappedLocation) bool { return wLoc.Text == path }) {
			safeText := encodeText(path)
			res[FilterFilename] = append(res[FilterFilename], WrappedLocation{
				Index:    0,
				locId:    0,
				Text:     path,
				SafeText: safeText,
				Enabled:  emptyFilterResultOrNotTargetRule || slices.Contains(filterResults[FilterFilename], safeText),
			})
		}
	}

	return res, enabledEntries
}

func LoadBeagleResults(resultsDirectory string) (map[string]*BeagleResult, error) {
	var err error
	beagleResults := make(map[string]*BeagleResult)

	if !filepath.IsAbs(resultsDirectory) {
		resultsDirectory, err = filepath.Abs(resultsDirectory)
		if err != nil {
			log.Fatal(err)
		}
	}

	log.Printf("[BeagleResults] Starting import of all results from directory: %s", resultsDirectory)
	startTime := time.Now()

	// The following isn't concurrent at all, but it's simple, and we don't care about ~1min load time for ~500 results
	if err = filepath.WalkDir(resultsDirectory, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if !d.IsDir() && filepath.Base(path) == "database.zip" {
			br, err := NewBeagleResult(filepath.Dir(path))
			if err != nil {
				log.Println("[BeagleResults] Failed to load result from basepath", filepath.Dir(path), ":", err.Error())
			} else {
				beagleResults[br.Metadata.PrettyName] = br
			}
		}

		return nil
	}); err != nil {
		log.Fatal("[BeagleResults] Error while walking the results path: ", err)
		return nil, err
	}

	if len(beagleResults) == 0 {
		log.Fatal("[BeagleResults] No results imported, check if results are present in ", resultsDirectory)
	}

	log.Printf("[BeagleResults] Finished import of %d results in %s", len(beagleResults), time.Since(startTime))

	return beagleResults, nil
}
