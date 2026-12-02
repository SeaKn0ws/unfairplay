package fairplay

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// ExportedModelKey contains private enrollment and optional application keys.
type ExportedModelKey struct {
	ModelSHA256    string         `json:"model_sha256"`
	ModelVersion   uint32         `json:"model_version"`
	Selector       *SINFSelector  `json:"selector,omitempty"`
	ModelKeyHex    string         `json:"model_key_hex"`
	ModelKeyCipher ModelKeyCipher `json:"model_key_cipher"`
	AppKeyHex      string         `json:"app_key_hex,omitempty"`
	AppKeyUsage    *AppKeyUsage   `json:"app_key_usage,omitempty"`
}

// ModelKeyCipher describes the actual model decoding path, not macOS's
// separate credential-based SINF wrapper.
type ModelKeyCipher struct {
	Algorithm  string `json:"algorithm"`
	KeyBits    int    `json:"key_bits"`
	DataSource string `json:"data_source"`
	IVSource   string `json:"iv_source"`
	IVHex      string `json:"iv_hex,omitempty"`
	Transform  string `json:"transform"`
}

type AppKeyUsage struct {
	Algorithm          string `json:"algorithm"`
	KeyBits            int    `json:"key_bits"`
	Source             string `json:"source"`
	PageKeyDerivation  string `json:"page_key_derivation"`
	DerivationIVSource string `json:"derivation_iv_source"`
	PageCipher         string `json:"page_cipher"`
	PageBytes          int    `json:"page_bytes"`
	PageIVSource       string `json:"page_iv_source"`
}

type ModelKeyExport struct {
	Schema          string             `json:"schema"`
	ValidationScope string             `json:"validation_scope"`
	SINFSHA256      string             `json:"sinf_sha256,omitempty"`
	SINFSelector    *SINFSelector      `json:"sinf_selector,omitempty"`
	Models          []ExportedModelKey `json:"models"`
}

// ExportModelKeys exports only model keys. A SINF is needed to obtain App keys.
func ExportModelKeys(modelPath, outputPath string) (ModelKeyExport, error) {
	return ExportSINFKeys(modelPath, "", outputPath)
}

// ExportSINFKeys optionally decodes a SINF using the existing provider's model
// selection and private-structure checks. It does not verify a SINF signature,
// a SUPF/SUPP envelope, or an IPA. The output never replaces an existing file.
func ExportSINFKeys(modelPath, sinfPath, outputPath string) (ModelKeyExport, error) {
	var empty ModelKeyExport
	if err := checkPlatform(); err != nil {
		return empty, err
	}
	if outputPath == "" {
		return empty, fmt.Errorf("model-key JSON output path is required")
	}
	info, err := os.Stat(modelPath)
	if err != nil {
		return empty, err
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
		return empty, err
	}
	result := ModelKeyExport{
		Schema:          "unfairplay-model-keys-v2",
		ValidationScope: "model-format-only; no SINF or IPA validated",
	}
	var sinf []byte
	var fields []sinfAtom
	var selectedDigest string
	if sinfPath != "" {
		sinfInfo, err := os.Stat(sinfPath)
		if err != nil {
			return empty, err
		}
		if !sinfInfo.Mode().IsRegular() {
			return empty, fmt.Errorf("SINF must be a regular file")
		}
		sinf, err = os.ReadFile(sinfPath)
		if err != nil {
			return empty, err
		}
		defer clear(sinf)
		// Reuse the same exact-selector, unique-decoding-model policy as IPA
		// decryption instead of trying arbitrary keys or weaker validation.
		var material KeyMaterial
		if info.IsDir() {
			material, err = ResolveLogicalKeyWithModels(sinf, packs)
		} else {
			material, err = ResolveLogicalKeyWithModel(sinf, packs[0])
		}
		clear(material.LogicalKey[:])
		if err != nil {
			return empty, err
		}
		selectedDigest = material.Evidence["model_sha256"].(string)
		fields, err = parseSINFFields(sinf)
		if err != nil {
			return empty, err
		}
		selector, err := sinfSelector(sinf, fields)
		if err != nil {
			return empty, err
		}
		result.SINFSelector = &selector
		result.SINFSHA256 = digest(sinf)
		result.ValidationScope = "SINF selector and decoded private structure only; no SINF signature, SUPF/SUPP envelope or IPA validated"
	}
	for index, pack := range packs {
		if selectedDigest != "" && digest(pack) != selectedDigest {
			continue
		}
		model, err := parseCurrentSINFModel(pack)
		if err != nil {
			return empty, fmt.Errorf("parse enrollment model %d: %w", index, err)
		}
		entry := ExportedModelKey{
			ModelSHA256: digest(pack), ModelVersion: model.version,
			ModelKeyHex:    hex.EncodeToString(model.key[:]),
			ModelKeyCipher: describeModelKeyCipher(model),
		}
		if model.hasSelector {
			selector := model.selector
			entry.Selector = &selector
		}
		if sinfPath != "" {
			if err := addExportedAppKey(&entry, model, sinf, fields); err != nil {
				clear(model.key[:])
				return empty, err
			}
		}
		clear(model.key[:])
		result.Models = append(result.Models, entry)
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return empty, err
	}
	data = append(data, '\n')
	defer clear(data)
	file, err := os.CreateTemp(filepath.Dir(outputPath), ".unfairplay-model-keys-*")
	if err != nil {
		return empty, err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return empty, err
	}
	if err := file.Close(); err != nil {
		return empty, err
	}
	if err := publishFiles([]stagedFile{{temporary: file.Name(), destination: outputPath}}, false); err != nil {
		return empty, err
	}
	return result, nil
}

func describeModelKeyCipher(model currentSINFModel) ModelKeyCipher {
	if model.version == 3 {
		return ModelKeyCipher{
			Algorithm: "AES-128-ECB + model output transforms", KeyBits: 128,
			DataSource: fmt.Sprintf("SINF[%d:%d] (model sourceOffset/sourceBytes)", model.sourceOffset, int64(model.sourceOffset)+int64(model.sourceBytes)),
			IVSource:   "none: independent AES block decryption, not CBC",
			Transform:  "AES-decrypt each 16-byte block; outputEncode per byte position, XOR outputMask, postDecode, XOR finalXOR; validate private structure",
		}
	}
	return ModelKeyCipher{
		Algorithm: "AES-128-CBC", KeyBits: 128,
		DataSource: "decoded priv[16:] excluding the optional 8-byte zero trailer; no PKCS#7 unpadding",
		IVSource:   "first 16 bytes of priv AFTER whitening/inputDecode (raw priv[0:16] only for zero whitening and identity tables); not the outer iviv atom",
		Transform:  "logical[i] = inputDecode[(i%16)*256 + (priv[i] XOR whitening[i%16])]; CBC-decrypt logical[16:] with IV logical[0:16]; append zero trailer and validate private structure",
	}
}

func addExportedAppKey(entry *ExportedModelKey, model currentSINFModel, sinf []byte, fields []sinfAtom) error {
	key, err := currentSINFPrivateKey(model, sinf, fields)
	if err != nil {
		return err
	}
	defer clear(key[:])
	entry.AppKeyHex = hex.EncodeToString(key[:])
	source := "decoded private key atom payload: plaintext[8:24] (innerKey, before logical-key encoding)"
	if model.version == 3 {
		source = "decoded v3 private key atom payload: plaintext[24:40] (innerKey, before logical-key encoding)"
	} else {
		private, err := sinfPrivatePayload(sinf, fields)
		if err != nil {
			return err
		}
		var iv [16]byte
		for i := range iv {
			iv[i] = model.inputDecode[i*256+int(private[i]^model.whitening[i])]
		}
		entry.ModelKeyCipher.IVHex = hex.EncodeToString(iv[:])
		clear(iv[:])
	}
	entry.AppKeyUsage = &AppKeyUsage{
		Algorithm: "AES-128 single-block encryption (ECB primitive) + pageFold", KeyBits: 128,
		DerivationIVSource: "none: the derivation uses independent AES input blocks, not CBC; the absolute file offset is input data, not an IV",
		Source:             source,
		PageKeyDerivation:  "Use innerKey as the effective AES key in pageKeyWithPadding: AES-encrypt three blocks composed from record[0:16] and the big-endian 64-bit absolute file byte offset, then pageFold/XOR/pageFold/XOR/pageFold. App key is not used directly as the page CBC key.",
		PageCipher:         "AES-128-CBC with the derived 16-byte page key", PageBytes: 4096,
		PageIVSource: "SUPF/SUPP PageRecord[16:32], independently for each 4096-byte page; not SINF iviv or the priv-decryption IV. SUPP index = absolute file offset / 4096; SUPF selects CPU type/subtype then indexes relative to the encrypted range. No page table was supplied, so actual page IVs are not exported.",
	}
	return nil
}
