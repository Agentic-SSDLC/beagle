package sbom

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestNormalizeUrl(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"https://github.com/org/repo.git", "https://github.com/org/repo"},
		{"git://github.com/org/repo", "https://github.com/org/repo"},
		{"git+https://github.com/org/repo", "https://github.com/org/repo"},
		{"github.com/org/repo", "https://github.com/org/repo"},
		{"https://github.com/org/repo", "https://github.com/org/repo"},
		// openshift-priv should NOT be rewritten (RH-specific normalization removed)
		{"https://github.com/openshift-priv/repo", "https://github.com/openshift-priv/repo"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := NormalizeUrl(tt.input)
			if got != tt.want {
				t.Errorf("NormalizeUrl(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestNewSbomProvider_RefreshAndQuery(t *testing.T) {
	products := []apiProduct{
		{Id: 1, Name: "test-product", Cpes: []string{"cpe:/a:test:product:1.0"}},
	}

	manifest := apiManifest{
		Builds: []apiManifestBuild{
			{
				Id: 10, Name: "build-1", Version: "1.0",
				Sources: []apiManifestBuildSource{
					{Source: "https://github.com/org/repo", Hash: "abc123", Provenance: "https://github.com/org/repo"},
				},
			},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /Products", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(products)
	})
	mux.HandleFunc("GET /products/id/{id}/manifest", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(manifest)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	filterFunc := func(url string) bool { return true }
	sp := NewSbomProvider(ts.URL, filterFunc)

	ctx := context.Background()
	sp.Refresh(ctx)

	found := sp.FindProductsForRepositoryUrl("https://github.com/org/repo")
	if len(found) != 1 {
		t.Fatalf("expected 1 product, got %d", len(found))
	}
	if found[0].Name != "test-product" {
		t.Errorf("expected product name 'test-product', got %q", found[0].Name)
	}
	if found[0].From != FromApi {
		t.Errorf("expected From=%q, got %q", FromApi, found[0].From)
	}
}

func TestNewSbomProvider_FilterFunc(t *testing.T) {
	products := []apiProduct{
		{Id: 1, Name: "product-1"},
	}
	manifest := apiManifest{
		Builds: []apiManifestBuild{
			{
				Sources: []apiManifestBuildSource{
					{Source: "https://github.com/org/included", Hash: "a", Provenance: "https://github.com/org/included"},
					{Source: "https://github.com/org/excluded", Hash: "b", Provenance: "https://github.com/org/excluded"},
				},
			},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /Products", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(products)
	})
	mux.HandleFunc("GET /products/id/{id}/manifest", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(manifest)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	filterFunc := func(url string) bool {
		return url == "https://github.com/org/included"
	}

	sp := NewSbomProvider(ts.URL, filterFunc)
	sp.Refresh(context.Background())

	if found := sp.FindProductsForRepositoryUrl("https://github.com/org/included"); len(found) != 1 {
		t.Errorf("expected 1 product for included repo, got %d", len(found))
	}
	if found := sp.FindProductsForRepositoryUrl("https://github.com/org/excluded"); len(found) != 0 {
		t.Errorf("expected 0 products for excluded repo, got %d", len(found))
	}
}

func TestSbomProvider_DatabaseRoundTrip(t *testing.T) {
	products := []apiProduct{
		{Id: 1, Name: "roundtrip-product"},
	}
	manifest := apiManifest{
		Builds: []apiManifestBuild{
			{Sources: []apiManifestBuildSource{
				{Source: "https://github.com/org/repo", Hash: "abc", Provenance: "https://github.com/org/repo"},
			}},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /Products", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(products)
	})
	mux.HandleFunc("GET /products/id/{id}/manifest", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(manifest)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	sp := NewSbomProvider(ts.URL, func(string) bool { return true })
	sp.Refresh(context.Background())

	tmpFile := filepath.Join(t.TempDir(), "sbom.json")
	if err := sp.DatabaseToFile(tmpFile); err != nil {
		t.Fatalf("DatabaseToFile failed: %v", err)
	}

	if _, err := os.Stat(tmpFile); err != nil {
		t.Fatalf("sbom file not created: %v", err)
	}

	db, err := FromFile(tmpFile)
	if err != nil {
		t.Fatalf("FromFile failed: %v", err)
	}

	found := db.FindProductsForRepositoryUrl("https://github.com/org/repo")
	if len(found) != 1 {
		t.Fatalf("expected 1 product after reload, got %d", len(found))
	}
	if found[0].Name != "roundtrip-product" {
		t.Errorf("expected 'roundtrip-product', got %q", found[0].Name)
	}
}

func TestApiSource_UsesConfigurableBaseUrl(t *testing.T) {
	var requestedPaths []string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		requestedPaths = append(requestedPaths, r.URL.Path)
		json.NewEncoder(w).Encode([]apiProduct{})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	sp := NewSbomProvider(ts.URL, func(string) bool { return true })
	sp.Refresh(context.Background())

	if len(requestedPaths) == 0 {
		t.Fatal("expected at least one request to the API")
	}
	if requestedPaths[0] != "/Products" {
		t.Errorf("expected first request to /Products, got %q", requestedPaths[0])
	}
}

func TestApiSource_ManifestEndpoint(t *testing.T) {
	var manifestRequested bool
	products := []apiProduct{{Id: 42, Name: "test"}}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /Products", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(products)
	})
	mux.HandleFunc("GET /products/id/42/manifest", func(w http.ResponseWriter, r *http.Request) {
		manifestRequested = true
		json.NewEncoder(w).Encode(apiManifest{})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	sp := NewSbomProvider(ts.URL, func(string) bool { return true })
	sp.Refresh(context.Background())

	if !manifestRequested {
		t.Error("expected manifest endpoint to be called for product id=42")
	}
}

func TestApiSource_MultipleProducts(t *testing.T) {
	products := make([]apiProduct, 3)
	for i := range products {
		products[i] = apiProduct{Id: i + 1, Name: fmt.Sprintf("product-%d", i+1)}
	}

	manifestCallCount := 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /Products", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(products)
	})
	mux.HandleFunc("GET /products/id/{id}/manifest", func(w http.ResponseWriter, r *http.Request) {
		manifestCallCount++
		repoUrl := fmt.Sprintf("https://github.com/org/repo-%s", r.PathValue("id"))
		json.NewEncoder(w).Encode(apiManifest{
			Builds: []apiManifestBuild{{
				Sources: []apiManifestBuildSource{
					{Source: repoUrl, Hash: "h", Provenance: repoUrl},
				},
			}},
		})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	sp := NewSbomProvider(ts.URL, func(string) bool { return true })
	sp.Refresh(context.Background())

	if manifestCallCount != 3 {
		t.Errorf("expected 3 manifest calls, got %d", manifestCallCount)
	}

	for i := 1; i <= 3; i++ {
		url := fmt.Sprintf("https://github.com/org/repo-%d", i)
		found := sp.FindProductsForRepositoryUrl(url)
		if len(found) != 1 {
			t.Errorf("expected 1 product for %s, got %d", url, len(found))
		}
	}
}

func TestFromFile_NonExistent(t *testing.T) {
	_, err := FromFile("/nonexistent/path/sbom.json")
	if err == nil {
		t.Error("expected error for non-existent file")
	}
}
