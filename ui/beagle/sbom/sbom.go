package sbom

import (
	"context"
	"log"
	"strings"
	"sync"
)

type FromEnum string
type GeneratedRepositoryId string
type GeneratedProductId string

const (
	FromApi FromEnum = "api"
)

type Repository struct {
	GeneratedId       GeneratedRepositoryId `json:"generated_id"`
	HttpRepositoryURL string                `json:"http_repository_url"`
	Hash              string                `json:"hash"`
}

type Product struct {
	GeneratedId GeneratedProductId `json:"generated_id"`
	Name        string             `json:"name"`
	Version     string             `json:"version"`
	Cpes        []string           `json:"cpes"`
	From        FromEnum           `json:"from"`
}

type IsOneOfScannedReposFunc func(shortGitHubRepositoryUrl string) bool

type DataSource interface {
	RefreshCache(ctx context.Context)
	Name() string
}

type SbomProvider struct {
	db      *Database
	sources []DataSource
}

func NormalizeUrl(s string) string {
	res := strings.TrimSuffix(s, ".git")

	res = strings.TrimPrefix(res, "git://")
	res = strings.TrimPrefix(res, "git+https://")

	if !strings.HasPrefix(res, "https://") {
		res = "https://" + res
	}

	return res
}

func NewSbomProvider(apiBaseUrl string, filterFunc IsOneOfScannedReposFunc) SbomProvider {
	var db Database = NewInMemoryDatabase()

	source := NewApiSource(apiBaseUrl, filterFunc, &db)

	return SbomProvider{
		db:      &db,
		sources: []DataSource{&source},
	}
}

func (sp *SbomProvider) Refresh(ctx context.Context) {
	var wg sync.WaitGroup

	for _, source := range sp.sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			log.Printf("[SbomProvider] %s refresh start\n", source.Name())
			source.RefreshCache(ctx)
			log.Printf("[SbomProvider] %s refresh done\n", source.Name())
		}()
	}

	wg.Wait()
	log.Println("[SbomProvider] All sources refreshed")
}

func (sp *SbomProvider) FindProductsForRepositoryUrl(url string) []Product {
	return (*sp.db).FindProductsForRepositoryUrl(url)
}

func (sp *SbomProvider) DatabaseToFile(path string) error {
	return (*sp.db).ToFile(path)
}

func (sp *SbomProvider) DatabaseFromFile(path string) error {
	db, err := FromFile(path)
	if err != nil {
		return err
	}

	sp.db = &db

	return nil
}
