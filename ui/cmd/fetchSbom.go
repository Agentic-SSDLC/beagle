package cmd

import (
	"beagle/beagle"
	"beagle/beagle/sbom"
	"context"
	"errors"
	"github.com/spf13/cobra"
	"log"
	"os"
	"os/signal"
	"strings"
)

func init() {
	rootCmd.AddCommand(fetchSbomCmd)
	fetchSbomCmd.PersistentFlags().StringP("data-basedir", "", "", "Processed data base directory")
	fetchSbomCmd.PersistentFlags().StringP("output-file", "", "", "Output file for SBOM data")
	fetchSbomCmd.PersistentFlags().StringP("sbom-api-url", "", "", "Base URL for the SBOM API")
	fetchSbomCmd.PersistentFlags().BoolP("only-scanned", "", true, "Limit data stored to scanned targets")
	_ = fetchSbomCmd.MarkPersistentFlagRequired("data-basedir")
	_ = fetchSbomCmd.MarkPersistentFlagDirname("data-basedir")
	_ = fetchSbomCmd.MarkPersistentFlagRequired("output-file")
	_ = fetchSbomCmd.MarkPersistentFlagRequired("sbom-api-url")
}

var fetchSbomCmd = &cobra.Command{
	Use:   "fetch-sbom",
	Short: "Fetch SBOM files",
	Run: func(cmd *cobra.Command, args []string) {
		dataBaseDir, _ := cmd.Flags().GetString("data-basedir")
		dataBaseDirFp, err := os.Stat(dataBaseDir)
		if dataBaseDirFp == nil || errors.Is(err, os.ErrNotExist) || !dataBaseDirFp.IsDir() {
			log.Fatal("Invalid value for --data-basedir, the directory does not exist")
		}

		filterFunc := func(repoUrl string) bool {
			return strings.HasPrefix(repoUrl, "https://github.com/")
		}

		if onlyKeepScannedOperators, _ := cmd.Flags().GetBool("only-scanned"); onlyKeepScannedOperators {
			operatorResults, err := beagle.LoadBeagleResults(dataBaseDir)
			if err != nil {
				log.Fatal(err)
			}

			filterFunc = func(repoUrl string) bool {
				for _, or := range operatorResults {
					if or.Metadata.Identifier == repoUrl {
						return true
					}
				}

				return false
			}
		}

		sbomApiUrl, _ := cmd.Flags().GetString("sbom-api-url")
		sbomProvider := sbom.NewSbomProvider(sbomApiUrl, filterFunc)
		ctx, _ := signal.NotifyContext(context.Background(), os.Interrupt)
		sbomProvider.Refresh(ctx)
		outputFilePath, _ := cmd.Flags().GetString("output-file")
		_ = sbomProvider.DatabaseToFile(outputFilePath)
	},
}
