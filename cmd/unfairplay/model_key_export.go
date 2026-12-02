package main

import (
	"encoding/json"
	"fmt"

	"github.com/DrWhax/unfairplay/pkg/fairplay"
	"github.com/spf13/cobra"
)

func newExportModelKeyCommand() *cobra.Command {
	var modelPath, sinfPath, outputPath, format string
	command := &cobra.Command{
		Use:   "export-model-key",
		Short: "Export model keys and optional SINF App key with algorithms and IV sources",
		Long:  "Export 16-byte modelKey values and describe their algorithms and IV sources. Add --sinf to decode one SINF with the matching model and export its App key and actual priv IV (CBC only). Without --sinf, a model directory exports every model; with --sinf, exactly one model must match. App keys derive page keys; page IVs come from SUPF/SUPP records and are not exported here. With --format kestrel-keyring, export exact selectors and direct-v2 model keys to the output file; print only a nonsecret summary. The default JSON is printed to stdout and written to a new mode-0600 file. This checks decoded SINF structure, not signatures or an IPA.",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			if format != "json" && format != "kestrel-keyring" {
				return fmt.Errorf("unsupported export format %q", format)
			}
			selected, err := selectedModelPath(modelPath)
			if err != nil {
				return err
			}
			if format == "kestrel-keyring" {
				if !command.Flags().Changed("output") {
					outputPath = "model.keyring"
				}
				result, err := fairplay.ExportKestrelKeyring(selected, sinfPath, outputPath)
				if err != nil {
					return err
				}
				return json.NewEncoder(command.OutOrStdout()).Encode(result)
			}
			result, err := fairplay.ExportSINFKeys(selected, sinfPath, outputPath)
			if err != nil {
				return err
			}
			encoder := json.NewEncoder(command.OutOrStdout())
			encoder.SetIndent("", "  ")
			return encoder.Encode(result)
		},
	}
	command.Flags().StringVar(&modelPath, "model", "", "Private enrollment model file or directory (defaults to saved models)")
	command.Flags().StringVar(&sinfPath, "sinf", "", "SINF file to decode and export its App key (optional)")
	command.Flags().StringVar(&outputPath, "output", "model-keys.json", "New private JSON file; existing files are never replaced")
	command.Flags().StringVar(&format, "format", "json", "Export format: json or kestrel-keyring (direct v2 only; no keys on stdout)")
	return command
}
