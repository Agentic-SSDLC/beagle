package ui

import (
	"beagle/beagle"
	"beagle/beagle/mcp"
	"beagle/beagle/service"
	"context"
	"embed"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const vscodeDockerImage = "ghcr.io/linuxserver/code-server"
const VscodeContainerPort = 18443
const VscodeCleanupSourcesDelay = time.Hour * 1

type WebserverOptions struct {
	ListenAddress            string
	RunVscodeMethod          string
	VscodePassword           string
	CodeQlBaseDir            string
	DataBaseDir              string
	SbomProviderDatabaseFile string
	SbomApiUrl               string
}

type vsCodeHandle struct {
	TempDir      string
	LastAccessed time.Time
	CleanupFunc  func()
}

func urlMustParse(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		log.Fatal(err)
	}
	return u
}

//go:embed all:static
var staticContent embed.FS

//go:embed all:templates
var templates embed.FS
var indexTemplate *template.Template
var beagleResultsTemplate *template.Template
var howToResultAnalysisTemplate *template.Template
var offeringsTemplate *template.Template

var vscodeConfigDir string
var RunVscodeAllowedValues = []string{"", "local", "podman"}
var vscodeBackendUrl = urlMustParse(fmt.Sprintf("http://127.0.0.1:%d", VscodeContainerPort))
var resultToVsCode sync.Map // string -> *vsCodeHandle

func executeCommandOrFatalError(cmd *exec.Cmd) {
	log.Println("Running:", cmd.String())

	if stdouterr, err := cmd.CombinedOutput(); err != nil {
		log.Println(string(stdouterr[:]))
		log.Fatal(err)
	}
}

func StartWebServer(options WebserverOptions) {
	serviceOptions := service.ServiceOptions{
		DataBaseDir:              options.DataBaseDir,
		CodeQlBaseDir:            options.CodeQlBaseDir,
		SbomProviderDatabaseFile: options.SbomProviderDatabaseFile,
		SbomApiUrl:               options.SbomApiUrl,
	}
	beagleService, err := service.NewBeagleService(serviceOptions)
	if err != nil {
		log.Fatal("Could not initialize BeagleService:", err)
	}

	templateFuncs := template.FuncMap{
		"humanizeLinesOfCode":            humanizeLinesOfCode,
		"displayName":                    displayName,
		"valuesToArray":                  valuesToArray,
		"ruleSelected":                   ruleSelected,
		"categoryExpandedSelected":       categoryExpandedSelected,
		"categoryExpandedSelectedResult": categoryExpandedSelectedResult,
		"ruleIdIsIndicator":              ruleIdIsIndicator,
		"ruleIdIsPathQuery":              ruleIdIsPathQuery,
		"isRuleIdStdLib":                 isRuleIdStdLib,
		"splitNewLine":                   splitNewLine,
		"containsNewLine":                containsNewLine,
		"descriptionsForRuleId":          descriptionsForRuleId,
		"markDown":                       markDown,
		"locationToGithubURL":            locationToGithubURL,
		"getResultsLocationsToSelector":  getResultsLocationsToSelector,
		"getEnabledLocationTexts":        getEnabledLocationTexts,
		"shouldDisplaySimpleResult":      shouldDisplaySimpleResult,
		"shouldDisplayComplexResult":     shouldDisplayComplexResult,
		"containsInt":                    containsInt,
	}

	indexTemplate = template.Must(template.New("index.html").Funcs(templateFuncs).ParseFS(templates, "templates/base.html", "templates/index.html"))
	beagleResultsTemplate = template.Must(template.New("results.html").Funcs(templateFuncs).ParseFS(templates, "templates/base.html", "templates/results.html"))
	howToResultAnalysisTemplate = template.Must(template.New("how-to-result-analysis.html").Funcs(templateFuncs).ParseFS(templates, "templates/base.html", "templates/how-to-result-analysis.html"))
	offeringsTemplate = template.Must(template.New("offerings.html").Funcs(templateFuncs).ParseFS(templates, "templates/base.html", "templates/offerings.html"))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var wg sync.WaitGroup

	if options.SbomProviderDatabaseFile != "" && options.SbomApiUrl != "" {
		ticker := time.NewTicker(time.Hour * 24 * 5) // Every 5 days
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					log.Println("Ticker: exiting normally")
					return
				case <-ticker.C:
					beagleService.RefreshSbom(ctx)
				}
			}
		}()
	}

	vscodeCleanupTicker := time.NewTicker(time.Minute)

	if options.RunVscodeMethod != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					log.Println("VsCode Cleanup Ticker: exiting normally")
					return
				case <-vscodeCleanupTicker.C:
					resultToVsCode.Range(func(k, v any) bool {
						handle := v.(*vsCodeHandle)
						if time.Now().After(handle.LastAccessed.Add(VscodeCleanupSourcesDelay)) {
							log.Printf("Cleaning up %s: %s\n", k, handle.TempDir)
							if err = os.RemoveAll(handle.TempDir); err != nil {
								log.Println(err)
							}
							resultToVsCode.Delete(k)
						}

						return true
					})
				}
			}
		}()
	}

	switch options.RunVscodeMethod {
	case "":
		log.Println("vscode is not enabled")
	case "local":
		log.Println("vscode will run locally (in-container mode)")
		wg.Add(1)
		go func() {
			defer wg.Done()
			vscodeConfigDir = "/config"
			// run the thing
			startVscode := exec.Command("/app/code-server/lib/node", "/app/code-server",
				"--disable-telemetry",
				"--user-data-dir", "/config/data", "--extensions-dir", "/config/extensions",
				"--bind-addr", fmt.Sprintf("127.0.0.1:%d", VscodeContainerPort))
			startVscode.Env = append(startVscode.Env, "PASSWORD="+options.VscodePassword)
			executeCommandOrFatalError(startVscode)
		}()

	case "podman":
		log.Println("vscode will run in podman (dev-mode)")
		wg.Add(1)
		go func() {
			defer wg.Done()

			vscodeConfigDir, err = os.MkdirTemp("", "vscode_*")
			if err != nil {
				log.Fatal(err)
				return
			}

			// run podman container
			executeCommandOrFatalError(exec.Command("podman", "run", "-d",
				"--name=vscode",
				"--replace",
				"-e", "PUID=0", "-e", "PGID=0",
				"-e", "PASSWORD="+options.VscodePassword,
				"-p", fmt.Sprintf("%d:8443", VscodeContainerPort),
				"-v", vscodeConfigDir+":/config:Z",
				"--restart", "unless-stopped",
				vscodeDockerImage,
			))

			// install the sarif viewer extension
			executeCommandOrFatalError(exec.Command("podman", "exec", "vscode", "/app/code-server/lib/node", "/app/code-server",
				"--user-data-dir", "/config/data", "--extensions-dir", "/config/extensions",
				"--install-extension", "ms-sarifvscode.sarif-viewer"))
		}()
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		onlyType := r.URL.Query().Get("only")
		if err = r.ParseForm(); r.Method == http.MethodPost && err != nil {
			http.Error(w, "", http.StatusBadRequest)
			return
		}

		var filterQueries []string
		if r.PostForm.Has("filter_queries") {
			filterQueries = r.PostForm["filter_queries"]
		}

		pageData := beagleService.GetSummaryPageData(onlyType, filterQueries)
		err = indexTemplate.Execute(w, pageData)
		if err != nil {
			log.Fatal(err)
		}
	})

	mux.HandleFunc("GET /favicon.ico", http.NotFound)

	mux.Handle("GET /static/", http.FileServer(http.FS(staticContent)))

	mux.HandleFunc("GET /how-to-result-analysis/", func(w http.ResponseWriter, r *http.Request) {
		if err = howToResultAnalysisTemplate.Execute(w, struct{ VsCodeEnabled bool }{VsCodeEnabled: options.RunVscodeMethod != ""}); err != nil {
			panic(err)
		}
	})

	mux.HandleFunc("/result/{beagleResult}", func(w http.ResponseWriter, r *http.Request) {
		if err = r.ParseForm(); r.Method == http.MethodPost && err != nil {
			http.Error(w, "", http.StatusBadRequest)
			return
		}

		var filterQueries []string
		filterResults := make(map[string][]string)

		for k, v := range r.PostForm {
			if k == "filter_queries" {
				filterQueries = v
			}

			if k == beagle.FilterFilename || k == beagle.FilterRuleId || strings.HasPrefix(k, "relatedLocation#") {
				filterResults[k] = v
			}
		}

		pageData, ok := beagleService.GetResultPageData(r.PathValue("beagleResult"), filterQueries, filterResults, options.RunVscodeMethod != "")
		if !ok {
			http.NotFound(w, r)
			return
		}

		err := beagleResultsTemplate.Execute(w, pageData)
		if err != nil {
			log.Fatal(err)
		}
	})

	mux.HandleFunc("GET /result/{beagleResult}/download/{resource}", func(w http.ResponseWriter, r *http.Request) {
		br, ok := beagleService.GetBeagleResult(r.PathValue("beagleResult"))
		if !ok {
			http.NotFound(w, r)
			return
		}

		allowedResources := []string{
			"database.zip",
			"metadata.json",
			"result.sarif",
			"workflow.analyze_step.codeql.log",
			"workflow.analyze_step.log",
			"workflow.build_step.codeql.log",
			"workflow.build_step.log",
		}

		resource := r.PathValue("resource")

		if !slices.Contains(allowedResources, resource) {
			http.NotFound(w, r)
			return
		}

		http.ServeFile(w, r, filepath.Join(br.BasePath, resource))
	})

	// This handler forwards everything to the correct vscode instance
	mux.HandleFunc("/result/{beagleResult}/vscode/{proxyPath...}", func(w http.ResponseWriter, r *http.Request) {
		br, ok := beagleService.GetBeagleResult(r.PathValue("beagleResult"))
		if !ok {
			http.NotFound(w, r)
			return
		}

		vscodeAny, ok := resultToVsCode.Load(br.Metadata.PrettyName)

		if !ok {
			log.Println("Preparing vscode env for", br.Metadata.PrettyName)
			// 1. create temp folder
			codeDir := filepath.Join(vscodeConfigDir, br.Metadata.PrettyName)
			log.Println("DEBUG: vscode directory for", br.Metadata.PrettyName, " is:", codeDir)
			if err = os.MkdirAll(codeDir, 0700); err != nil {
				log.Println(err)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}

			// 2. extract the source code in the folder
			if err = br.ExtractSourceFileToDir(codeDir); err != nil {
				log.Println(err.Error())
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}

			// 3. copy result.sarif in the folder
			if err = br.CopySarifToDir(codeDir); err != nil {
				log.Println(err.Error())
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}

			vscodeAny = &vsCodeHandle{
				TempDir:      codeDir,
				LastAccessed: time.Now(),
				CleanupFunc: func() {
					log.Println("DEBUG: Cleaning up temp dir:", codeDir)
					if err = os.RemoveAll(codeDir); err != nil {
						log.Println(err.Error())
					}
				},
			}

			// 4. register it
			resultToVsCode.Store(br.Metadata.PrettyName, vscodeAny)
		}

		var vscodeForResult = vscodeAny.(*vsCodeHandle)
		(*vscodeForResult).LastAccessed = time.Now()

		redirectPath := filepath.Join(r.PathValue("proxyPath"))
		if !strings.HasPrefix(redirectPath, "/") {
			redirectPath = "/" + redirectPath
		}

		proxy := httputil.NewSingleHostReverseProxy(vscodeBackendUrl)
		r.URL.Path = redirectPath
		proxy.ServeHTTP(w, r)
	})

	mux.HandleFunc("GET /offerings", func(w http.ResponseWriter, r *http.Request) {
		pageData := beagleService.GetOfferingsPageData()
		err = offeringsTemplate.Execute(w, pageData)
		if err != nil {
			log.Fatal(err)
		}
	})

	mcpServer, err := mcp.NewBeagleMcpServer(beagleService)
	if err != nil {
		log.Fatal(err)
	}
	mux.Handle("/mcp", mcpServer.ToStreamableHttpHandler())

	httpServer := &http.Server{
		Addr:    options.ListenAddress,
		Handler: mux,
	}

	// webserver up running thread
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("Webserver: Listening for requests on %s", options.ListenAddress)
		if err = httpServer.ListenAndServe(); err != nil {
			log.Fatal(err)
		}
		log.Println("Webserver: shut down")
	}()

	// webserver kill thread
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		log.Printf("Webserver: shutting down...")
		if err = httpServer.Shutdown(context.Background()); err != nil {
			log.Fatal(err)
		}
	}()

	wg.Wait()
	log.Printf("webserver and ticker exited cleanly")
}
