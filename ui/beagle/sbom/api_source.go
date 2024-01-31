package sbom

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/sourcegraph/conc/pool"
)

const numberOfParallelRequests = 4

type ApiSource struct {
	apiBaseUrl     string
	client         *http.Client
	keepResultFunc IsOneOfScannedReposFunc
	db             *Database
}

type apiProduct struct {
	Id             int      `json:"id"`
	Name           string   `json:"name"`
	PsProduct      string   `json:"ps_product"`
	PsModule       string   `json:"ps_module"`
	PsUpdateStream string   `json:"ps_update_stream"`
	PsProductName  string   `json:"ps_product_name"`
	Cpes           []string `json:"cpes"`
}

func (p apiProduct) toStoreProduct() Product {
	return Product{
		GeneratedId: GeneratedProductId(fmt.Sprintf("api_product_id-%d", p.Id)),
		Name:        p.Name,
		Cpes:        p.Cpes,
		From:        FromApi,
	}
}

type apiManifestBuildSource struct {
	Source     string `json:"source"`
	Hash      string `json:"hash"`
	Provenance string `json:"provenance"`
}

func (s *apiManifestBuildSource) toStoreSource() Repository {
	return Repository{
		GeneratedId:       GeneratedRepositoryId(fmt.Sprintf("%s#%s", s.Source, s.Hash)),
		HttpRepositoryURL: s.Provenance,
		Hash:              s.Hash,
	}
}

func (s *apiManifestBuildSource) NormalizeUrls() {
	s.Provenance = NormalizeUrl(s.Provenance)
	s.Source = NormalizeUrl(s.Source)
}

type apiManifestBuild struct {
	Id        int                      `json:"id"`
	Name      string                   `json:"name"`
	Nvr       string                   `json:"nvr"`
	Version   string                   `json:"version"`
	BuildType string                   `json:"build_type"`
	Sources   []apiManifestBuildSource `json:"sources"`
}

type apiManifest struct {
	Builds []apiManifestBuild `json:"builds"`
	Cpes   []string           `json:"cpes"`
}

func (d *ApiSource) Name() string { return "api" }

func NewApiSource(apiBaseUrl string, filterFunc IsOneOfScannedReposFunc, database *Database) ApiSource {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}

	return ApiSource{
		apiBaseUrl: apiBaseUrl,
		client: &http.Client{
			Timeout:   5 * time.Minute,
			Transport: tr,
		},
		keepResultFunc: filterFunc,
		db:             database,
	}
}

func (d *ApiSource) fetchAllProducts(ctx context.Context) ([]apiProduct, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", d.apiBaseUrl+"/Products", nil)
	response, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}

	res := make([]apiProduct, 0)

	err = json.NewDecoder(response.Body).Decode(&res)
	if err != nil {
		return nil, err
	}

	return res, nil
}

func (d *ApiSource) fetchManifest(ctx context.Context, product apiProduct) error {
	apiEndpoint := fmt.Sprintf("%s/products/id/%d/manifest", d.apiBaseUrl, product.Id)
	req, _ := http.NewRequestWithContext(ctx, "GET", apiEndpoint, nil)
	response, err := d.client.Do(req)
	if err != nil {
		return err
	}

	manifest := apiManifest{}
	err = json.NewDecoder(response.Body).Decode(&manifest)
	if err != nil {
		return err
	}

	for _, build := range manifest.Builds {
		for _, source := range build.Sources {
			source.NormalizeUrls()
			if source.Provenance != "" && d.keepResultFunc(source.Provenance) {
				(*d.db).StoreRelation(product.toStoreProduct(), source.toStoreSource())
			}
		}
	}

	return nil
}

func (d *ApiSource) RefreshCache(ctx context.Context) {
	log.Println("Starting Refreshing API Source Cache")
	allProducts, err := d.fetchAllProducts(ctx)
	if err != nil {
		log.Println("[ApiSource] Error fetching/parsing all Products:", err)
		return
	}

	workers := pool.New().WithMaxGoroutines(numberOfParallelRequests).WithContext(ctx)

	for _, product := range allProducts {
		workers.Go(func(ctx context.Context) error {
			log.Println("[ApiSource] DEBUG fetch+process for product Id", product.Id)
			if err = d.fetchManifest(ctx, product); err != nil {
				return err
			}
			return nil
		})
	}

	workers.Wait()
}
