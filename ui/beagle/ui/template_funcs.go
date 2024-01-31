package ui

import (
	"beagle/beagle"
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/url"
	"slices"
	"strings"

	"github.com/securego/gosec/v2/report/sarif"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/util"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

/*
 * "1000" -> "1,000"
 */
func humanizeLinesOfCode(num uint64) string {
	p := message.NewPrinter(language.English)
	return p.Sprint(num)
}

func displayName(metadata beagle.Metadata) template.HTML {
	t := template.Must(template.New("path").Parse(`<sl-icon name="{{$.Icon}}"></sl-icon> <b>{{$.Path}}</b> ({{$.Tag}})`))

	if metadata.Type == beagle.TypeOperator {
		parsed, err := url.Parse(metadata.Identifier)
		if err == nil && (parsed.Host == "github.com" || strings.HasPrefix(parsed.Host, "gitlab")) {
			icon := strings.Split(parsed.Host, ".")[0]
			if !slices.Contains([]string{"github", "gitlab"}, icon) {
				icon = "git"
			}

			var buf bytes.Buffer
			err = t.ExecuteTemplate(&buf, "path", struct {
				Icon string
				Path string
				Tag  string
			}{
				Icon: icon,
				Path: strings.Trim(parsed.Path, "/"),
				Tag:  metadata.VersionTag,
			})
			if err != nil {
				log.Fatal(err)
			}
			return template.HTML(buf.String())
		}

	} else if metadata.Type == beagle.TypeRpm {
		var buf bytes.Buffer
		err := t.ExecuteTemplate(&buf, "path", struct {
			Icon string
			Path string
			Tag  string
		}{
			Icon: "box-seam",
			Path: strings.ReplaceAll(metadata.Identifier, "-", "/"),
			Tag:  metadata.VersionTag,
		})
		if err != nil {
			log.Fatal(err)
		}
		return template.HTML(buf.String())
	}

	return "ERROR"
}

func valuesToArray(els ...any) []any {
	return els
}

func ruleSelected(filterQueries []string, ruleId string) template.HTMLAttr {
	var res string

	if filterQueries == nil || slices.Contains(filterQueries, ruleId) {
		res = "selected"
	}

	return template.HTMLAttr(res)
}

func categoryExpandedSelected(filterQueries []string, bucketRules []string) template.HTMLAttr {
	// No selection means all queries
	if filterQueries == nil {
		return template.HTMLAttr("selected")
	}

	rulesInBucketEnabled := make([]string, 0, len(bucketRules))
	var res string

	for _, rule := range bucketRules {
		if slices.Contains(filterQueries, rule) {
			rulesInBucketEnabled = append(rulesInBucketEnabled, rule)
		}
	}

	if len(bucketRules) == len(rulesInBucketEnabled) {
		res = "selected"
	} else if len(rulesInBucketEnabled) > 0 && len(rulesInBucketEnabled) < len(bucketRules) {
		res = "expanded"
	}

	return template.HTMLAttr(res)
}

func categoryExpandedSelectedResult(filterQueries []string, bucketRules map[string][]*sarif.Result) template.HTMLAttr {
	// No selection means all queries
	if filterQueries == nil {
		return template.HTMLAttr("selected")
	}

	rulesInBucketEnabled := make([]string, 0, len(bucketRules))
	var res string

	for ruleId := range bucketRules {
		if slices.Contains(filterQueries, ruleId) {
			rulesInBucketEnabled = append(rulesInBucketEnabled, ruleId)
		}
	}

	if len(bucketRules) == len(rulesInBucketEnabled) {
		res = "selected"
	} else if len(rulesInBucketEnabled) > 0 && len(rulesInBucketEnabled) < len(bucketRules) {
		res = "expanded"
	}

	return template.HTMLAttr(res)
}

func ruleIdIsIndicator(s string) bool {
	return strings.HasPrefix(s, "go/beagle-queries-indicator/")
}

func ruleIdIsPathQuery(s string) bool {
	return strings.HasPrefix(s, "go/beagle-path-queries/")
}

func isRuleIdStdLib(s string) bool {
	return !strings.HasPrefix(s, "go/beagle-queries-indicator/") && !strings.HasPrefix(s, "go/beagle-path-queries/")
}

func splitNewLine(s string) []string {
	arr := strings.Split(s, "\n")
	return arr
}

func containsNewLine(s string) bool {
	return strings.Contains(s, "\n")
}

func descriptionsForRuleId(br *beagle.BeagleResult, ruleId string) beagle.RuleDescription {
	return br.GetRuleDescriptionFromId(ruleId)
}

func markDown(br *beagle.BeagleResult, args ...string) template.HTML {
	source := strings.Join(args, "")
	md := goldmark.New(
		goldmark.WithParserOptions(
			parser.WithASTTransformers(util.Prioritized(NewSarifAnchorTransformer(br), 0)),
		),
	)
	var buf bytes.Buffer
	if err := md.Convert([]byte(source), &buf); err != nil {
		panic(err)
	}
	// We crudely remove the start and end <p> tags
	finalString := buf.String()
	if strings.HasPrefix(finalString, "<p>") && strings.HasSuffix(finalString, "</p>\n") {
		finalString = finalString[3 : len(finalString)-1-4]
	}
	return template.HTML(finalString)
}

func locationToGithubURL(location sarif.PhysicalLocation, br beagle.BeagleResult) string {
	var buf bytes.Buffer
	var err error
	filename := location.ArtifactLocation.URI
	line := 0
	if location.Region != nil && location.Region.StartLine > line {
		line = location.Region.StartLine
	}

	if br.Metadata.Type == beagle.TypeOperator {
		tmpl := "[{{.Filename}}:{{.Line}}]({{.Target}})"
		githubUrl, _ := url.Parse(br.Metadata.Identifier)
		githubUrl.Fragment = fmt.Sprintf("L%d", location.Region.StartLine)
		githubUrl = githubUrl.JoinPath("blob", br.Metadata.VersionCommitId, filename)

		err = template.Must(template.New("githubLink").Parse(tmpl)).Execute(&buf, struct {
			Target   string
			Filename string
			Line     int
		}{
			Target:   githubUrl.String(),
			Filename: filename,
			Line:     line,
		})

	} else if br.Metadata.Type == beagle.TypeRpm {
		tmpl := "{{.Filename}}:{{.Line}}"
		err = template.Must(template.New("src").Parse(tmpl)).Execute(&buf, struct {
			Filename string
			Line     int
		}{
			Filename: filename,
			Line:     line,
		})

	} else {
		err = errors.New(fmt.Sprintf("unknown type: %s", br.Metadata.Type))
	}

	if err != nil {
		panic(err)
	}

	return buf.String()
}

func getResultsLocationsToSelector(filterResults map[string][]string, results []*sarif.Result) map[string][]beagle.WrappedLocation {
	res := make(map[string][]beagle.WrappedLocation)

	if len(results) == 0 { // Should never happen
		return res
	}

	for _, result := range results {
		locs, _ := beagle.ResultResolveLocations(result, filterResults)

		for filterCategory, filters := range locs {
			if _, ok := res[filterCategory]; !ok {
				res[filterCategory] = filters
			} else {
				res[filterCategory] = slices.Concat(res[filterCategory], filters)
			}
		}
	}

	// "unique" on the results
	for filterCategory, v := range res {
		slices.SortFunc(v, func(a, b beagle.WrappedLocation) int { return strings.Compare(a.SafeText, b.SafeText) })
		res[filterCategory] = slices.CompactFunc(v, func(a beagle.WrappedLocation, b beagle.WrappedLocation) bool {
			return a.SafeText == b.SafeText
		})
	}

	return res
}

func getEnabledLocationTexts(locationTextToEnabled []beagle.WrappedLocation) template.HTML {
	res := make([]string, 0, len(locationTextToEnabled))

	for _, wloc := range locationTextToEnabled {
		if wloc.Enabled {
			res = append(res, wloc.SafeText)
		}
	}

	return template.HTML(strings.Join(res, " "))
}

func shouldDisplaySimpleResult(filterResults map[string][]string, result *sarif.Result) bool {
	if len(filterResults) == 0 {
		return true
	}

	locs, _ := beagle.ResultResolveLocations(result, filterResults)

	for _, wLocArray := range locs {
		if !slices.ContainsFunc(wLocArray, func(wLoc beagle.WrappedLocation) bool { return wLoc.Enabled }) {
			return false
		}
	}

	return true
}

func shouldDisplayComplexResult(filterResults map[string][]string, result *sarif.Result) []int {
	var res []int

	// Fast path (when we have no filters)
	messageParts := strings.Split(result.Message.Text, "\n")

	if len(filterResults) == 0 {
		for i := 0; i < len(messageParts); i++ {
			res = append(res, i)
		}

		return res
	}

	// Slow path
	locs, enabledEntries := beagle.ResultResolveLocations(result, filterResults)

	if len(locs[beagle.FilterFilename]) == 0 { // Should probably not happen
		return []int{}
	}

	for _, al := range locs[beagle.FilterFilename] {
		if !al.Enabled {
			return []int{}
		}
	}

	return enabledEntries
}

func containsInt(slice []int, val int) bool {
	return slices.Contains(slice, val)
}
