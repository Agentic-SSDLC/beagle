package sbom

import (
	"encoding/json"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
)

type Database interface {
	StoreRelation(Product, Repository)
	FindProductsForRepositoryUrl(url string) []Product
	FindRepositoriesForProduct(id GeneratedProductId) []Repository
	ToFile(path string) error
	UniqueProductName()
}

type InMemoryDatabase struct {
	Products            map[GeneratedProductId]Product                 `json:"Products"`
	ProductToRepository map[GeneratedProductId][]GeneratedRepositoryId `json:"ProductToRepository"`
	Repositories        map[GeneratedRepositoryId]Repository           `json:"Repositories"`
	RepositoryToProduct map[GeneratedRepositoryId][]GeneratedProductId `json:"RepositoryToProduct"`
	lock                sync.RWMutex                                   // Needed since data sources can hammer here with possibly overlapping repositories
}

func NewInMemoryDatabase() *InMemoryDatabase {
	return &InMemoryDatabase{
		Products:            make(map[GeneratedProductId]Product),
		ProductToRepository: make(map[GeneratedProductId][]GeneratedRepositoryId),
		Repositories:        make(map[GeneratedRepositoryId]Repository),
		RepositoryToProduct: make(map[GeneratedRepositoryId][]GeneratedProductId),
	}
}

func (imd *InMemoryDatabase) StoreRelation(product Product, repository Repository) {
	imd.lock.Lock()
	defer imd.lock.Unlock()

	log.Println("[InMemoryDatabase] Storing product-repository relation", product.GeneratedId, "<->", repository.GeneratedId)
	if _, ok := imd.Products[product.GeneratedId]; !ok {
		imd.Products[product.GeneratedId] = product
	}

	if _, ok := imd.Repositories[repository.GeneratedId]; !ok {
		imd.Repositories[repository.GeneratedId] = repository
	}

	if repos, ok := imd.ProductToRepository[product.GeneratedId]; ok {
		if !slices.Contains(repos, repository.GeneratedId) {
			imd.ProductToRepository[product.GeneratedId] = append(repos, repository.GeneratedId)
		}
	} else {
		imd.ProductToRepository[product.GeneratedId] = []GeneratedRepositoryId{repository.GeneratedId}
	}

	if products, ok := imd.RepositoryToProduct[repository.GeneratedId]; ok {
		if !slices.Contains(products, product.GeneratedId) {
			imd.RepositoryToProduct[repository.GeneratedId] = append(products, product.GeneratedId)
		}
	} else {
		imd.RepositoryToProduct[repository.GeneratedId] = []GeneratedProductId{product.GeneratedId}
	}
}

func (imd *InMemoryDatabase) FindProductsForRepositoryUrl(url string) []Product {
	imd.lock.RLock()
	defer imd.lock.RUnlock()
	for _, repo := range imd.Repositories {
		if repo.HttpRepositoryURL == url {
			if productIds, ok := imd.RepositoryToProduct[repo.GeneratedId]; ok {
				products := make([]Product, 0, len(productIds))

				for _, productId := range productIds {
					products = append(products, imd.Products[productId])
				}

				return products
			} else {
				break
			}
		}
	}

	return []Product{}
}

func (imd *InMemoryDatabase) FindRepositoriesForProduct(id GeneratedProductId) []Repository {
	imd.lock.RLock()
	defer imd.lock.RUnlock()
	panic("implement me")
}

func (imd *InMemoryDatabase) ToFile(path string) error {
	imd.lock.RLock()
	log.Println("[InMemoryDatabase] Writing database to", path)
	defer imd.lock.RUnlock()
	rawbytes, err := json.Marshal(imd)
	if err != nil {
		return err
	}

	if err = os.WriteFile(path, rawbytes, 0644); err != nil {
		return err
	}

	return nil
}

func FromFile(path string) (Database, error) {
	var imd InMemoryDatabase

	rawbytes, err := os.ReadFile(path)
	if err != nil {
		return &imd, err
	}

	err = json.Unmarshal(rawbytes, &imd)
	if err != nil {
		return &imd, err
	}

	return &imd, nil
}

// UniqueProductName This merges product ids based on the product name.
// The merged product id is a concatenation of the ones it replaces.
func (imd *InMemoryDatabase) UniqueProductName() {
	imd.lock.Lock()
	defer imd.lock.Unlock()

	productNames := make(map[string][]GeneratedProductId)

	for _, product := range imd.Products {
		if _, ok := productNames[product.Name]; ok {
			productNames[product.Name] = append(productNames[product.Name], product.GeneratedId)
		} else {
			productNames[product.Name] = []GeneratedProductId{product.GeneratedId}
		}
	}

	for productName, productIds := range productNames {
		if len(productIds) > 1 {
			log.Println("Merging products with name", productName)

			newFrom := imd.Products[productIds[0]].From
			newCpes := imd.Products[productIds[0]].Cpes
			newProductId := productIds[0]

			for _, productId := range productIds[1:] {
				newProductId = newProductId + "~" + productId

				for _, cpe := range imd.Products[productId].Cpes {
					if !slices.Contains(newCpes, cpe) {
						newCpes = slices.Concat(newCpes)
					}
				}

				if !strings.Contains(string(newFrom), string(imd.Products[productId].From)) {
					newFrom = newFrom + "+" + imd.Products[productId].From
				}
			}

			newProduct := Product{
				GeneratedId: newProductId,
				Name:        productName,
				Version:     imd.Products[productIds[0]].Version,
				Cpes:        newCpes,
				From:        newFrom,
			}

			// Out with the old
			for _, pid := range productIds {
				delete(imd.Products, pid)
			}

			// We want a set of repositories, let's settle for a map
			repositoriesMap := make(map[GeneratedRepositoryId]bool)
			for _, pid := range productIds {
				for _, repoId := range imd.ProductToRepository[pid] {
					repositoriesMap[repoId] = true
				}
				delete(imd.ProductToRepository, pid)
			}

			repositoriesToInsert := make([]GeneratedRepositoryId, 0, len(repositoriesMap))
			for repoId := range repositoriesMap {

				repositoriesToInsert = append(repositoriesToInsert, repoId)

				// fixes Repository -> product(s) data
				imd.RepositoryToProduct[repoId] = slices.DeleteFunc(imd.RepositoryToProduct[repoId], func(id GeneratedProductId) bool {
					return slices.Contains(productIds, id)
				})
				imd.RepositoryToProduct[repoId] = append(imd.RepositoryToProduct[repoId], newProductId)
			}

			// In with the new
			imd.Products[newProductId] = newProduct
			imd.ProductToRepository[newProductId] = repositoriesToInsert
		}
	}
}
