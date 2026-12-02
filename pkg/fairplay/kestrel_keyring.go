package fairplay

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
)

// KestrelKeyringExport deliberately omits keys and account selectors from stdout.
type KestrelKeyringExport struct {
	Schema          string `json:"schema"`
	Entries         int    `json:"entries"`
	ValidationScope string `json:"validation_scope"`
}

// ExportKestrelKeyring writes exact SINF selectors and direct-v2 model keys.
// Kestrel's 16-byte key transport cannot represent nonidentity model codecs.
// The optional SINF selects and validates one model, without claiming signature
// verification or IPA/runtime validation. Existing files are never replaced.
func ExportKestrelKeyring(modelPath, sinfPath, outputPath string) (KestrelKeyringExport, error) {
	var result KestrelKeyringExport
	if err := checkPlatform(); err != nil {
		return result, err
	}
	if outputPath == "" {
		return result, fmt.Errorf("keyring output path is required")
	}
	info, err := os.Stat(modelPath)
	if err != nil {
		return result, err
	}
	var packs [][]byte
	if info.IsDir() {
		packs, err = readEnrollmentModelRegistry(modelPath)
	} else {
		var pack []byte
		pack, err = readEnrollmentModel(modelPath)
		packs = [][]byte{pack}
	}
	defer clearModelPacks(packs)
	if err != nil {
		return result, err
	}
	selected := ""
	result = KestrelKeyringExport{Schema: "kestrel-keyring-v2", ValidationScope: "direct-v2 model format only; no SINF, IPA or runtime validated"}
	if sinfPath != "" {
		info, err := os.Stat(sinfPath)
		if err != nil {
			return KestrelKeyringExport{}, err
		}
		if !info.Mode().IsRegular() || info.Size() > 4096 {
			return KestrelKeyringExport{}, fmt.Errorf("SINF must be a regular file of at most 4096 bytes")
		}
		sinf, err := os.ReadFile(sinfPath)
		if err != nil {
			return KestrelKeyringExport{}, err
		}
		defer clear(sinf)
		material, err := ResolveLogicalKeyWithModels(sinf, packs)
		clear(material.LogicalKey[:])
		if err != nil {
			return KestrelKeyringExport{}, err
		}
		selected = material.Evidence["model_sha256"].(string)
		result.ValidationScope = "SINF selector and private structure validated; no signature, IPA or runtime validated"
	}
	var payload bytes.Buffer
	defer func() { clear(payload.Bytes()) }()
	payload.WriteString("# Kestrel MMIO v2 keyring: direct FairPlay v2 model keys\n")
	seen := make(map[SINFSelector]bool)
	for _, pack := range packs {
		if selected != "" && digest(pack) != selected {
			continue
		}
		model, err := parseCurrentSINFModel(pack)
		if err != nil {
			return KestrelKeyringExport{}, err
		}
		err = appendKestrelEntry(&payload, model, seen)
		clear(model.key[:])
		if err != nil {
			return KestrelKeyringExport{}, err
		}
		result.Entries++
	}
	if result.Entries == 0 || result.Entries > 64 {
		return KestrelKeyringExport{}, fmt.Errorf("Kestrel keyring requires 1..64 unique entries")
	}
	file, err := os.CreateTemp(filepath.Dir(outputPath), ".unfairplay-keyring-*")
	if err != nil {
		return KestrelKeyringExport{}, err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(payload.Bytes()); err != nil {
		return KestrelKeyringExport{}, err
	}
	if err := file.Close(); err != nil {
		return KestrelKeyringExport{}, err
	}
	if err := publishFiles([]stagedFile{{temporary: file.Name(), destination: outputPath}}, false); err != nil {
		return KestrelKeyringExport{}, err
	}
	return result, nil
}

func appendKestrelEntry(payload *bytes.Buffer, model currentSINFModel, seen map[SINFSelector]bool) error {
	defer clear(model.key[:])
	if model.version != 2 || !model.hasSelector || model.whitening != [16]byte{} {
		return fmt.Errorf("Kestrel key-only compatibility requires a selector-bound v2 model with zero whitening")
	}
	for i, value := range model.inputDecode {
		if value != byte(i%256) {
			return fmt.Errorf("Kestrel key-only compatibility requires identity input tables; export of the AES key alone would lose required transforms")
		}
	}
	if seen[model.selector] {
		return fmt.Errorf("duplicate model selector cannot be represented by a Kestrel keyring")
	}
	seen[model.selector] = true
	fmt.Fprintf(payload, "%08x %08x %x\n", model.selector.User, model.selector.Key, model.key)
	return nil
}
