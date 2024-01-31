package cmd

import (
	"beagle/beagle/ui"
	"errors"
	"log"
	"os"
	"slices"

	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(uiCmd)
	uiCmd.PersistentFlags().StringP("listen-addr", "", "0.0.0.0:8080", "Listen address")
	uiCmd.PersistentFlags().StringP("run-vscode", "", "", "How to run vscode: 'local' or 'podman'")
	uiCmd.PersistentFlags().StringP("codeql-basedir", "", "", "CodeQL base directory (with packages)")
	uiCmd.PersistentFlags().StringP("data-basedir", "", "", "Processed data base directory")
	uiCmd.PersistentFlags().StringP("sbom-json", "", "", "SBOM JSON file for the targets")
	uiCmd.PersistentFlags().StringP("sbom-api-url", "", "", "Base URL for the SBOM API")
	_ = uiCmd.MarkPersistentFlagRequired("data-basedir")
	_ = uiCmd.MarkPersistentFlagDirname("data-basedir")
	_ = uiCmd.MarkPersistentFlagDirname("codeql-basedir")
	_ = uiCmd.MarkPersistentFlagFilename("sbom-json", "json")
}

var uiCmd = &cobra.Command{
	Use:   "ui",
	Short: "Starts Beagle UI",
	Run: func(cmd *cobra.Command, args []string) {
		listenAddr, _ := cmd.Flags().GetString("listen-addr")

		runVscodeMethod, _ := cmd.Flags().GetString("run-vscode")
		if !slices.Contains(ui.RunVscodeAllowedValues, runVscodeMethod) {
			log.Fatal("Invalid value for --run-vscode, should be one of 'local', 'podman'")
		}
		vscodePassword := os.Getenv("VSCODE_PASSWORD")
		if vscodePassword == "" && runVscodeMethod != "" {
			log.Fatal("VSCODE_PASSWORD environment variable is required and cannot be empty")
		}

		codeqlBasedir, _ := cmd.Flags().GetString("codeql-basedir")
		if codeqlBasedir != "" {
			codeqlBasedirFp, err := os.Stat(codeqlBasedir)
			if codeqlBasedirFp == nil || errors.Is(err, os.ErrNotExist) || !codeqlBasedirFp.IsDir() {
				log.Fatal("Invalid value for --codeql-basedir, the directory does not exist")
			}
		}

		dataBaseDir, _ := cmd.Flags().GetString("data-basedir")
		dataBaseDirFp, err := os.Stat(dataBaseDir)
		if dataBaseDirFp == nil || errors.Is(err, os.ErrNotExist) || !dataBaseDirFp.IsDir() {
			log.Fatal("Invalid value for --data-basedir, the directory does not exist")
		}

		sbomProviderJson, _ := cmd.Flags().GetString("sbom-json")
		if sbomProviderJson != "" {
			sbomProviderJsonFp, err := os.Stat(sbomProviderJson)
			if sbomProviderJsonFp == nil || err != nil || sbomProviderJsonFp.IsDir() {
				log.Fatal("Invalid value for --sbom-json, the file does not exist")
			}
		}

		sbomApiUrl, _ := cmd.Flags().GetString("sbom-api-url")
		if sbomApiUrl != "" && sbomProviderJson == "" {
			log.Fatal("--sbom-api-url requires --sbom-json to be set")
		}

		ui.StartWebServer(ui.WebserverOptions{
			ListenAddress:            listenAddr,
			RunVscodeMethod:          runVscodeMethod,
			VscodePassword:           vscodePassword,
			CodeQlBaseDir:            codeqlBasedir,
			DataBaseDir:              dataBaseDir,
			SbomProviderDatabaseFile: sbomProviderJson,
			SbomApiUrl:               sbomApiUrl,
		})
	},
}
