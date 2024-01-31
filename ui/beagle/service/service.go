package service

import (
	"beagle/beagle"
	"beagle/beagle/sbom"
	"bufio"
	"bytes"
	"context"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/securego/gosec/v2/report/sarif"
	"golang.org/x/net/html"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

// ServiceOptions holds the configuration for the BeagleService.
type ServiceOptions struct {
	DataBaseDir              string
	CodeQlBaseDir            string
	SbomProviderDatabaseFile string
	SbomApiUrl               string
}

// BeagleService encapsulates all the data and business logic for the Beagle UI.
type BeagleService struct {
	beagleResults            map[string]*beagle.BeagleResult
	queryIdToQhelp           map[string]template.HTML
	sbomProviderDatabaseFile string
	sbomApiUrl               string
}

// NewBeagleService creates a new BeagleService and initializes it with data.
func NewBeagleService(options ServiceOptions) (*BeagleService, error) {
	beagleResults, err := beagle.LoadBeagleResults(options.DataBaseDir)
	if err != nil {
		return nil, err
	}

	if options.SbomProviderDatabaseFile != "" {
		loadSbomDb(beagleResults, options.SbomProviderDatabaseFile)
	}

	uniqueQueryRules := make(map[string]bool)
	for _, br := range beagleResults {
		br.FillRuleIdsMap(&uniqueQueryRules)
	}
	queryIdToQhelp, err := loadQhelpFiles(uniqueQueryRules, options.CodeQlBaseDir)
	if err != nil {
		log.Println("Could not load '*.qhelp' files:", err)
	}

	return &BeagleService{
		beagleResults:            beagleResults,
		queryIdToQhelp:           queryIdToQhelp,
		sbomProviderDatabaseFile: options.SbomProviderDatabaseFile,
		sbomApiUrl:               options.SbomApiUrl,
	}, nil
}

// RefreshSbom refreshes the SBOM database.
func (s *BeagleService) RefreshSbom(ctx context.Context) {
	if s.sbomProviderDatabaseFile == "" || s.sbomApiUrl == "" {
		return
	}

	log.Println("Ticker: Refreshing SBOM database")
	filterFunc := func(repoUrl string) bool {
		for _, br := range s.beagleResults {
			if br.Metadata.Identifier == repoUrl {
				return true
			}
		}
		return false
	}

	sbomProvider := sbom.NewSbomProvider(s.sbomApiUrl, filterFunc)
	sbomProvider.Refresh(ctx)

	err := sbomProvider.DatabaseToFile(s.sbomProviderDatabaseFile)
	if err != nil {
		log.Println("Ticker: Failed to store SBOM database to file")
		return
	}

	log.Println("Ticker: Reloading SBOM database from file")
	loadSbomDb(s.beagleResults, s.sbomProviderDatabaseFile)
}

func loadSbomDb(beagleResults map[string]*beagle.BeagleResult, sbomProviderDatabaseFile string) {
	sbomDb, err := sbom.FromFile(sbomProviderDatabaseFile)
	if err != nil {
		log.Println("Could not load SBOM from", sbomProviderDatabaseFile, "with error:", err)
	} else {
		// Let's do the unique on product names here as it simplifies our lives for displaying info
		sbomDb.UniqueProductName()

		for _, br := range beagleResults {
			if sbomProducts := sbomDb.FindProductsForRepositoryUrl(br.Metadata.Identifier); len(sbomProducts) > 0 {
				br.SbomProducts = sbomProducts
			}
		}
	}
}

func loadQhelpFiles(rulesWithResult map[string]bool, codeQlBaseDir string) (map[string]template.HTML, error) {
	res := make(map[string]template.HTML)

	if codeQlBaseDir == "" {
		return res, nil
	}

	err := filepath.WalkDir(codeQlBaseDir, func(s string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if filepath.Ext(d.Name()) == ".qhelp" {
			// If it fails, it fails, let's not bother with it
			qlFileName := strings.TrimSuffix(s, ".qhelp")
			if queryId, err := extractIdFromQlFile(qlFileName + ".ql"); err == nil && queryId != "" {
				if _, ok := rulesWithResult[queryId]; !ok {
					// We don't care about rules for which we have no results
					return nil
				}

				if c, err := os.ReadFile(s); err == nil {
					res[queryId] = qhelpTransform(c, filepath.Dir(s))
				}
			}
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return res, nil
}

func extractIdFromQlFile(qlFileName string) (string, error) {
	idSearchString := " * @id "

	qlFile, err := os.Open(qlFileName)
	if err != nil {
		return "", err
	}
	defer qlFile.Close()
	scanner := bufio.NewScanner(qlFile)
	scanner.Split(bufio.ScanLines)

	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, idSearchString) {
			id := strings.TrimPrefix(line, idSearchString)
			id = strings.Split(id, " ")[0]
			id = strings.TrimSpace(id)
			return id, nil
		}
	}

	return "", nil
}

func qhelpTransform(c []byte, basePath string) template.HTML {
	doNotPrintTags := []string{"qhelp", "overview", "recommendation", "example", "references", "html", "head", "script", "body"}
	readBuf := bytes.NewReader(c)
	var outBuf bytes.Buffer
	writer := io.Writer(&outBuf)

	doc, err := html.Parse(readBuf)
	if err != nil {
		log.Fatal(err)
	}

	var f func(*html.Node)
	f = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "sample":

				for _, a := range n.Attr {
					if a.Key == "src" {
						effectiveFilePath := filepath.Join(basePath, a.Val)
						sampleSrcContents, err := os.ReadFile(effectiveFilePath)
						if err != nil {
							log.Println("Error opening file", effectiveFilePath, ":", err)
							writer.Write([]byte(`<p class="no-sample-node">Cannot represent &lt;sample&gt; node with <code>src=` + html.EscapeString(a.Val) + "</code>. The file was not found.</p>"))
						} else {
							writer.Write([]byte(`<pre class="sample-node-code">`))
							writer.Write(sampleSrcContents)
							writer.Write([]byte(`</pre>`))
						}
					}
				}

			case "overview", "recommendation", "example", "references":
				writer.Write([]byte(`<div id="` + n.Data + `">`))
				writer.Write([]byte("<h3>" + cases.Title(language.English).String(n.Data) + "</h3>"))
				defer writer.Write([]byte("</div>")) // write after all children nodes are rendered

			default:
				if !slices.Contains(doNotPrintTags, n.Data) {
					html.Render(writer, n)
					return
				}
			}
		}

		for c := n.FirstChild; c != nil; c = c.NextSibling {
			f(c)
		}
	}

	f(doc)

	return template.HTML(outBuf.String())
}

// SummaryPageData holds the data for the main page.
type SummaryPageData struct {
	Metrics               resultMetricsDisplay
	BeagleResults         map[string]*summaryResult
	BucketRuleIds         bucketRuleIds
	PreviousFilterQueries []string
	RulesToLevels         map[string]string
	RulesCount            map[string]int
	OnlyType              string
}

type summaryResult struct {
	Metadata     beagle.Metadata
	Metrics      beagle.ResultMetrics
	SbomProducts []sbom.Product
}

type bucketRuleIds struct {
	BeagleIndicators  []string
	BeaglePathQueries []string
	Other             []string
}

// GetSummaryPageData returns the data for the main page.
func (s *BeagleService) GetSummaryPageData(onlyType string, filterQueries []string) SummaryPageData {
	fullResultMetrics := s.computeResultMetrics(onlyType)

	var bucketRulesId bucketRuleIds
	for _, ruleId := range fullResultMetrics.SortedQueryResultsRuleIdCount {
		if strings.HasPrefix(ruleId, beagle.BeagleIndicatorRuleIdPrefix) {
			bucketRulesId.BeagleIndicators = append(bucketRulesId.BeagleIndicators, ruleId)
		} else if strings.HasPrefix(ruleId, beagle.BeaglePathQueryRuleIdPrefix) {
			bucketRulesId.BeaglePathQueries = append(bucketRulesId.BeaglePathQueries, ruleId)
		} else {
			bucketRulesId.Other = append(bucketRulesId.Other, ruleId)
		}
	}

	sort.Strings(bucketRulesId.BeagleIndicators)
	sort.Strings(bucketRulesId.BeaglePathQueries)

	filteredTargets := make(map[string]*summaryResult)
	rulesCount := make(map[string]int)
	rulesToLevels := make(map[string]string)

	for resultName, br := range s.beagleResults {
		if onlyType != "" && onlyType != br.Metadata.Type {
			continue
		}

		for ruleId, count := range br.Metrics.QueryResultsRuleIdCount {
			rulesCount[ruleId] += count
		}

		for rule, level := range br.Metrics.RuleToLevel {
			rulesToLevels[rule] = level
		}

		if filterQueries == nil {
			// No filters, let's add all and sort out the metrics
			filteredTargets[resultName] = &summaryResult{
				Metadata:     br.Metadata,
				Metrics:      br.Metrics,
				SbomProducts: br.SbomProducts,
			}
		} else {
			for ruleId, count := range br.Metrics.QueryResultsRuleIdCount {
				if slices.Contains(filterQueries, ruleId) {
					sor := filteredTargets[resultName]
					if sor == nil {
						sor = new(summaryResult)
						sor.SbomProducts = br.SbomProducts
						sor.Metadata = br.Metadata // Copy the metadata over
						sor.Metrics = beagle.ResultMetrics{}
						sor.Metrics.RuleToLevel = br.Metrics.RuleToLevel // Copy the ruleToLevel over, for display
						sor.Metrics.QueryResultsRuleIdCount = make(map[string]int)
						sor.Metrics.QueryResultsSeverity = make(map[string]int)
						filteredTargets[resultName] = sor
					}

					sor.Metrics.QueryResultsRuleIdCount[ruleId] = count
					sor.Metrics.QueryResultsSeverity[sor.Metrics.RuleToLevel[ruleId]] += count
				}
			}
		}
	}

	onlyTypePretty := onlyType
	if onlyTypePretty == beagle.TypeOperator {
		onlyTypePretty = "Operators"
	} else if onlyTypePretty == beagle.TypeRpm {
		onlyTypePretty = "RPMs"
	}

	return SummaryPageData{
		Metrics:               fullResultMetrics,
		BeagleResults:         filteredTargets,
		BucketRuleIds:         bucketRulesId,
		PreviousFilterQueries: filterQueries,
		RulesToLevels:         rulesToLevels,
		RulesCount:            rulesCount,
		OnlyType:              onlyTypePretty,
	}
}

type resultMetricsDisplay struct {
	QueryResultsRuleIdCount       map[string]int
	QueryResultsSeverity          map[string]int
	SortedQueryResultsRuleIdCount []string
	NumberRepositories            int
	LinesOfCode                   uint64
}

func (s *BeagleService) computeResultMetrics(onlyType string) resultMetricsDisplay {
	resultMetrics := resultMetricsDisplay{
		NumberRepositories:      len(s.beagleResults),
		QueryResultsSeverity:    make(map[string]int),
		QueryResultsRuleIdCount: make(map[string]int),
		LinesOfCode:             s.sumLinesOfCode(),
	}

	for _, br := range s.beagleResults {
		if onlyType != "" && onlyType != br.Metadata.Type {
			continue
		}
		for severity, count := range br.Metrics.QueryResultsSeverity {
			resultMetrics.QueryResultsSeverity[severity] += count
		}
		for ruleId, count := range br.Metrics.QueryResultsRuleIdCount {
			resultMetrics.QueryResultsRuleIdCount[ruleId] += count
		}
	}

	// Compute sorted list of ruleId according to count (desc)
	resultMetrics.SortedQueryResultsRuleIdCount = make([]string, 0, len(resultMetrics.QueryResultsRuleIdCount))

	for k := range resultMetrics.QueryResultsRuleIdCount {
		resultMetrics.SortedQueryResultsRuleIdCount = append(resultMetrics.SortedQueryResultsRuleIdCount, k)
	}

	sort.SliceStable(resultMetrics.SortedQueryResultsRuleIdCount, func(i, j int) bool {
		return resultMetrics.QueryResultsRuleIdCount[resultMetrics.SortedQueryResultsRuleIdCount[i]] > resultMetrics.QueryResultsRuleIdCount[resultMetrics.SortedQueryResultsRuleIdCount[j]]
	})

	return resultMetrics
}

func (s *BeagleService) sumLinesOfCode() uint64 {
	var sum uint64
	for _, br := range s.beagleResults {
		sum += br.Metrics.LinesOfCode
	}

	return sum
}

// GetResultPageData returns the data for the result page.
func (s *BeagleService) GetResultPageData(resultName string, filterQueries []string, filterResults map[string][]string, vsCodeEnabled bool) (ResultPageData, bool) {
	br, ok := s.beagleResults[resultName]
	if !ok {
		return ResultPageData{}, false
	}

	return ResultPageData{
		Result:     br,
		PrettyName: br.Metadata.PrettyName,
		WorkflowLogs: []string{
			"workflow.build_step.log",
			"workflow.build_step.codeql.log",
			"workflow.analyze_step.log",
			"workflow.analyze_step.codeql.log",
		},
		BucketedResults:         br.GetBucketedQueryResults(nil),
		FilteredBucketedResults: br.GetBucketedQueryResults(filterQueries),
		PreviousFilterQueries:   filterQueries,
		FilterResults:           filterResults,
		QueriesHelp:             s.queryIdToQhelp,
		VsCodeEnabled:           vsCodeEnabled,
	}, true
}

// GetOfferingsPageData returns the data for the offerings page.
func (s *BeagleService) GetOfferingsPageData() OfferingsPageData {
	offerings := make(map[string]sbom.Product)
	offeringsToBeagleResults := make(map[sbom.GeneratedProductId][]*beagle.BeagleResult)
	offeringSourcesWithDuplicates := make(map[sbom.FromEnum]int)

	for _, br := range s.beagleResults {
		for _, p := range br.SbomProducts {
			offeringSourcesWithDuplicates[p.From] += 1
			offerings[p.Name] = p

			if _, ok := offeringsToBeagleResults[p.GeneratedId]; !ok {
				offeringsToBeagleResults[p.GeneratedId] = []*beagle.BeagleResult{}
			}

			offeringsToBeagleResults[p.GeneratedId] = append(offeringsToBeagleResults[p.GeneratedId], br)
		}
	}

	numberOfRepositoriesCovered := 0
	for _, ors := range offeringsToBeagleResults {
		sort.Slice(ors, func(a, b int) bool {
			return ors[a].Metadata.Identifier < ors[b].Metadata.Identifier
		})
		numberOfRepositoriesCovered += len(ors)
	}

	sortedOfferingNames := make([]string, 0, len(offerings))
	for on := range offerings {
		sortedOfferingNames = append(sortedOfferingNames, on)
	}
	sort.Slice(sortedOfferingNames, func(i, j int) bool {
		// case-insensitive sort
		return strings.ToLower(sortedOfferingNames[i]) < strings.ToLower(sortedOfferingNames[j])
	})

	return OfferingsPageData{
		Offerings:                     offerings,
		OfferingsToBeagleResults:      offeringsToBeagleResults,
		OfferingSourcesWithDuplicates: offeringSourcesWithDuplicates,
		SortedOfferingNames:           sortedOfferingNames,
		NumberOfRepositoriesCovered:   numberOfRepositoriesCovered,
	}
}

// GetBeagleResult returns a single beagle result.
func (s *BeagleService) GetBeagleResult(name string) (*beagle.BeagleResult, bool) {
	br, ok := s.beagleResults[name]
	return br, ok
}

// FindControllersForResource finds controllers that touch a given resource type.
func (s *BeagleService) FindControllersForResource(resTypeName string) (map[string]string, error) {
	/* Initially I thought we would need some context deadline or concurrency to have this work when the type requested
	 * is "Secret" but no... it's all plenty fast so let's keep it simple :)
	 */
	res := make(map[string]string)
	for _, beagleResult := range s.beagleResults {
		err := beagleResult.SarifResultVisit(func(sarifResult sarif.Result) error {
			if sarifResult.RuleID == "go/beagle-queries-indicator/kubernetes-client-ops-resource" &&
				strings.Contains(strings.ToLower(sarifResult.Message.Text), resTypeName) {
				operatorName := beagleResult.Metadata.PrettyName
				// No string builder here since it'd be more annoying (but probably more performant)
				res[operatorName] = fmt.Sprintf("%s\n%s", res[operatorName], sarifResult.Message.Text)
			}
			return nil
		})

		if err != nil {
			return nil, err
		}
	}

	return res, nil
}

// ScannerResultsForProject returns a summary of all beagle results.
func (s *BeagleService) ScannerResultsForProject(projectName string) []*ScanResultSummary {
	summaries := make([]*ScanResultSummary, 0, len(s.beagleResults))
	for id, br := range s.beagleResults {
		if projectName != "" && !strings.Contains(br.Metadata.PrettyName, projectName) {
			continue
		}

		summaries = append(summaries, &ScanResultSummary{
			ID:                     id,
			PrettyName:             br.Metadata.PrettyName,
			FindingCountBySeverity: br.Metrics.QueryResultsSeverity,
			FindingCountByRuleId:   br.Metrics.QueryResultsRuleIdCount,
			Repo:                   br.Metadata.Identifier,
			Type:                   br.Metadata.Type,
		})
	}
	// Sort by pretty name for consistent output
	sort.Slice(summaries, func(i, j int) bool {
		return summaries[i].PrettyName < summaries[j].PrettyName
	})
	return summaries
}

// ListRules lists all unique rules found in the results.
func (s *BeagleService) ListRules() []Rule {
	rules := make(map[string]Rule)

	addRuleToRules := func(rules *map[string]Rule, br *beagle.BeagleResult, ruleId string) {
		if _, ok := (*rules)[ruleId]; !ok {
			desc := br.GetRuleDescriptionFromId(ruleId)
			(*rules)[ruleId] = Rule{
				ID:          ruleId,
				Name:        desc.ShortDescription,
				Description: desc.FullDescription,
				Severity:    desc.Severity,
			}
		}
	}

	for _, br := range s.beagleResults {

		resultQueryBuckets := br.GetBucketedQueryResults([]string{})
		for r, _ := range resultQueryBuckets.BeagleIndicators {
			addRuleToRules(&rules, br, r)
		}
		for r, _ := range resultQueryBuckets.BeaglePathQueries {
			addRuleToRules(&rules, br, r)
		}
		for r, _ := range resultQueryBuckets.Other {
			addRuleToRules(&rules, br, r)
		}

	}

	ruleList := make([]Rule, 0, len(rules))
	for _, rule := range rules {
		ruleList = append(ruleList, rule)
	}

	sort.Slice(ruleList, func(i, j int) bool {
		return ruleList[i].ID > ruleList[j].ID
	})

	return ruleList
}
