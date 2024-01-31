package mcp

import (
	"beagle/beagle/sbom"
	"context"
	"embed"
	"errors"
	"fmt"
	"log"
	"strings"

	"beagle/beagle/service"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/securego/gosec/v2/report/sarif"
)

// We embed the docs (everything in this directory with a .md suffix) to make it easier/safer
//
//go:embed *.md
var mcpDocsFolder embed.FS

type BeagleMcpServer struct {
	mcpServer     *server.MCPServer
	beagleService *service.BeagleService
}

func NewBeagleMcpServer(beagleService *service.BeagleService) (*BeagleMcpServer, error) {
	bms := BeagleMcpServer{
		server.NewMCPServer("Beagle MCP Server", "1.0.0", server.WithToolCapabilities(false)),
		beagleService,
	}

	if err := bms.addBeagleTools(); err != nil {
		return nil, err
	}
	if err := bms.addBeagleResources(); err != nil {
		return nil, err
	}

	return &bms, nil
}

func (bms *BeagleMcpServer) ToStreamableHttpHandler() *server.StreamableHTTPServer {
	return server.NewStreamableHTTPServer(bms.mcpServer)
}

/*
 * Resources
 */
func handleReadDocResource(ctx context.Context, req mcp.ReadResourceRequest) ([]mcp.ResourceContents, error) {
	content, err := mcpDocsFolder.ReadFile(req.Params.URI)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", req.Params.URI, err)
	}

	trc := mcp.TextResourceContents{
		Meta:     nil,
		URI:      req.Params.URI,
		MIMEType: "text/markdown",
		Text:     string(content),
	}

	return []mcp.ResourceContents{trc}, nil
}

func (bms *BeagleMcpServer) addBeagleResources() error {
	dirEnt, err := mcpDocsFolder.ReadDir(".")
	if err != nil {
		return err
	}

	if len(dirEnt) == 0 {
		return errors.New("could not find documents/resources for MCP server")
	}

	for _, ent := range dirEnt {
		entPrettyName := fmt.Sprintf("doc://%s", ent.Name())
		log.Printf("[MCP] adding %s to resource %s", ent.Name(), entPrettyName)
		bms.mcpServer.AddResource(
			mcp.NewResource(
				entPrettyName,
				ent.Name(),
				mcp.WithResourceDescription(ent.Name()),
				mcp.WithMIMEType("text/markdown"),
			),
			handleReadDocResource)
	}

	return nil
}

/*
 * Tools
 */
func (bms *BeagleMcpServer) findControllersForResource(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	resTypeName, err := req.RequireString("resourceType")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	log.Println("[MCP] Find Controllers for Resource Type:", resTypeName)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Controllers for Resource %s:", resTypeName))

	referencesFound, err := bms.beagleService.FindControllersForResource(strings.ToLower(resTypeName))
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	for operator, refs := range referencesFound {
		sb.WriteString(fmt.Sprintf("\nin operator '%s':\n%s", operator, refs))
	}

	return mcp.NewToolResultText(sb.String()), nil
}

func (bms *BeagleMcpServer) scannerResults(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	filterByName := req.GetString("filter_by_project_name", "")
	log.Printf("[MCP] scanner results (filter_by_project_name '%s')\n", filterByName)
	summaries := bms.beagleService.ScannerResultsForProject(filterByName)
	return mcp.NewToolResultJSON(struct {
		ResultSummaries []*service.ScanResultSummary `json:"result_summaries"`
	}{
		ResultSummaries: summaries,
	})
}

func (bms *BeagleMcpServer) getSarifForProject(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	projectName, err := req.RequireString("project_name")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	log.Println("[MCP] Get Sarif for Project", projectName)

	br, ok := bms.beagleService.GetBeagleResult(projectName)
	if !ok {
		return mcp.NewToolResultError(fmt.Sprintf("id '%s' not found", projectName)), nil
	}

	return mcp.NewToolResultJSON(br.GetSarif())
}

func (bms *BeagleMcpServer) listRules(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	log.Println("[MCP] Listing rules")
	rules := bms.beagleService.ListRules()
	return mcp.NewToolResultJSON(struct {
		Rules []service.Rule `json:"rules"`
	}{
		Rules: rules,
	})
}

func (bms *BeagleMcpServer) listOfferings(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	log.Println("[MCP] Listing Offerings")
	opd := bms.beagleService.GetOfferingsPageData()
	res := struct {
		Offerings                map[string]sbom.Product
		OfferingsToBeagleResults map[sbom.GeneratedProductId][]*service.ScanResultSummary
	}{
		Offerings: opd.Offerings,
	}

	res.OfferingsToBeagleResults = make(map[sbom.GeneratedProductId][]*service.ScanResultSummary)
	for productId, results := range opd.OfferingsToBeagleResults {
		res.OfferingsToBeagleResults[productId] = make([]*service.ScanResultSummary, len(results))

		for _, result := range results {
			summaries := bms.beagleService.ScannerResultsForProject(result.Metadata.PrettyName)
			if len(summaries) == 1 {
				res.OfferingsToBeagleResults[productId] = append(res.OfferingsToBeagleResults[productId], summaries[0])
			} else {
				log.Printf("[MCP] found %d results for product '%s', expected only 1.", len(summaries), productId)
			}
		}
	}

	return mcp.NewToolResultJSON(res)
}

func (bms *BeagleMcpServer) ruleResultsForProject(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	projectName, err := req.RequireString("project_name")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	ruleId, err := req.RequireString("rule_id")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	log.Printf("[MCP] Get results for RuleID '%s' in Project '%s'\n", ruleId, projectName)
	br, ok := bms.beagleService.GetBeagleResult(projectName)
	if !ok {
		return mcp.NewToolResultError(fmt.Sprintf("project id '%s' not found", projectName)), nil
	}

	results := make(map[string][]sarif.Result)
	sarifVisitorFunc := func(r sarif.Result) error {
		if strings.Contains(r.RuleID, ruleId) {
			if _, ok := results[r.RuleID]; ok {
				results[r.RuleID] = append(results[r.RuleID], r)
			} else {
				results[r.RuleID] = []sarif.Result{r}
			}
		}

		return nil
	}

	if err = br.SarifResultVisit(sarifVisitorFunc); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	return mcp.NewToolResultJSON(results)
}

func (bms *BeagleMcpServer) addBeagleTools() error {
	findControllersForResourceTool := mcp.NewTool("find_controllers_for_resource",
		mcp.WithDescription("Finds all controllers that touch a given resource type"),
		mcp.WithString("resourceType",
			mcp.Required(),
			mcp.Description("Type name of the resource"),
		),
	)
	bms.mcpServer.AddTool(findControllersForResourceTool, bms.findControllersForResource)

	listResultsTool := mcp.NewTool("list_results",
		mcp.WithDescription("Lists all scanner results for projects."),
		mcp.WithString("filter_by_project_name", mcp.Description("Optional. Filters by project name.")),
	)
	bms.mcpServer.AddTool(listResultsTool, bms.scannerResults)

	getSarif := mcp.NewTool("get_sarif",
		mcp.WithDescription("Retrieves the SARIF file for a given project."),
		mcp.WithString("project_name", mcp.Required(), mcp.Description("The name of the project to get the SARIF file for.")),
	)
	bms.mcpServer.AddTool(getSarif, bms.getSarifForProject)

	listRulesTool := mcp.NewTool("list_rules",
		mcp.WithDescription("Lists all unique rule IDs found in all of the results."),
	)
	bms.mcpServer.AddTool(listRulesTool, bms.listRules)

	listOfferingsTool := mcp.NewTool("list_offerings",
		mcp.WithDescription("Lists all offerings. An offering contains several projects."),
	)
	bms.mcpServer.AddTool(listOfferingsTool, bms.listOfferings)

	ruleResultsForProjectTool := mcp.NewTool("rule_results_for_project",
		mcp.WithDescription("Finds rule results for a given project."),
		mcp.WithString("project_name", mcp.Required(), mcp.Description("The name of the project to find.")),
		mcp.WithString("rule_id", mcp.Required(), mcp.Description("The ID of the rule to get results for. Partial string matches for the Rule ID are supported.")),
	)
	bms.mcpServer.AddTool(ruleResultsForProjectTool, bms.ruleResultsForProject)

	return nil
}
