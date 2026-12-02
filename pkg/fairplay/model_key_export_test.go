package fairplay

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestExportModelKeysVersions(t *testing.T) {
	selector := SINFSelector{User: 0x11223344, Key: 2}
	innerKey := [16]byte{0xaa, 0xbb, 0xcc}
	_, v3 := syntheticCurrentSINFV3Fixture(t, selector, innerKey)
	model := syntheticLegacyModel()
	packs := [][]byte{legacyModelPack(model), selectorBoundModelPack(t, selector), v3}
	for i, pack := range packs {
		t.Run(fmt.Sprintf("v%d", i+1), func(t *testing.T) {
			dir := t.TempDir()
			input, output := filepath.Join(dir, "model.bin"), filepath.Join(dir, "keys.json")
			if err := os.WriteFile(input, pack, 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := ExportModelKeys(input, output)
			if err != nil {
				t.Fatal(err)
			}
			if result.Schema != "unfairplay-model-keys-v2" || len(result.Models) != 1 {
				t.Fatalf("bad export: %+v", result)
			}
			key := result.Models[0]
			if key.ModelKeyHex != hex.EncodeToString(model.key[:]) || key.ModelKeyHex == hex.EncodeToString(innerKey[:]) {
				t.Fatal("export did not contain the model AES key")
			}
			if key.ModelVersion != uint32(i+1) || key.ModelSHA256 != digest(pack) {
				t.Fatal("wrong model metadata")
			}
			if i == 0 {
				if key.Selector != nil {
					t.Fatal("legacy model acquired a selector")
				}
			} else if key.Selector == nil || *key.Selector != selector {
				t.Fatal("wrong selector")
			}
			data, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			var decoded ModelKeyExport
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(result, decoded) {
				t.Fatal("JSON differs from returned export")
			}
			info, err := os.Stat(output)
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("output permissions: %v, %v", info, err)
			}
		})
	}
}

func TestExportModelKeysRegistry(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := uint32(1); i <= 2; i++ {
		pack := selectorBoundModelPack(t, SINFSelector{User: i, Key: 2})
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.bin", i)), pack, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	output := filepath.Join(t.TempDir(), "keys.json")
	result, err := ExportModelKeys(dir, output)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Models) != 2 || result.Models[0].Selector.User != 1 || result.Models[1].Selector.User != 2 {
		t.Fatal("registry keys lost or reordered")
	}
}

func TestExportModelKeysRejectsInvalidInputs(t *testing.T) {
	for _, kind := range []string{"missing", "unsafe-file", "unsafe-directory", "empty-registry", "mixed-invalid-registry", "invalid-table", "symlink-in-registry", "empty-output"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			input := filepath.Join(dir, "model.bin")
			output := filepath.Join(t.TempDir(), "keys.json")
			pack := selectorBoundModelPack(t, SINFSelector{User: 1, Key: 2})
			if kind == "invalid-table" {
				pack[89] = pack[88]
			}
			if kind != "missing" && kind != "empty-registry" {
				if err := os.WriteFile(input, pack, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "unsafe-file":
				if err := os.Chmod(input, 0o644); err != nil {
					t.Fatal(err)
				}
			case "unsafe-directory":
				if err := os.Chmod(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				input = dir
			case "empty-registry":
				input = dir
			case "mixed-invalid-registry":
				if err := os.WriteFile(filepath.Join(dir, "z.bin"), []byte("bad model"), 0o600); err != nil {
					t.Fatal(err)
				}
				input = dir
			case "symlink-in-registry":
				if err := os.Symlink(input, filepath.Join(dir, "z.bin")); err != nil {
					t.Fatal(err)
				}
				input = dir
			case "empty-output":
				output = ""
			}
			result, err := ExportModelKeys(input, output)
			if err == nil || len(result.Models) != 0 {
				t.Fatal("invalid input returned keys")
			}
			if output != "" {
				if _, err := os.Lstat(output); !os.IsNotExist(err) {
					t.Fatal("invalid input published output")
				}
			}
		})
	}
}

func TestExportModelKeysNeverReplacesOutput(t *testing.T) {
	for _, kind := range []string{"existing", "symlink", "directory", "input", "missing-parent"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "model.bin")
			pack := selectorBoundModelPack(t, SINFSelector{User: 1, Key: 2})
			if err := os.WriteFile(input, pack, 0o600); err != nil {
				t.Fatal(err)
			}
			output := filepath.Join(dir, "keys.json")
			switch kind {
			case "existing":
				if err := os.WriteFile(output, []byte("keep"), 0o644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(input, output); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(output, 0o700); err != nil {
					t.Fatal(err)
				}
			case "input":
				output = input
			case "missing-parent":
				output = filepath.Join(dir, "absent", "keys.json")
			}
			if result, err := ExportModelKeys(input, output); err == nil || len(result.Models) != 0 {
				t.Fatal("unsafe destination accepted")
			}
			current, err := os.ReadFile(input)
			if err != nil || !bytes.Equal(current, pack) {
				t.Fatal("input changed")
			}
			if kind == "existing" {
				current, err := os.ReadFile(output)
				if err != nil || string(current) != "keep" {
					t.Fatal("output replaced")
				}
			}
			leftovers, err := filepath.Glob(filepath.Join(dir, ".unfairplay-model-keys-*"))
			if err != nil || len(leftovers) != 0 {
				t.Fatal("temporary exports not cleaned up")
			}
		})
	}
}

func TestExportSINFKeysVersions(t *testing.T) {
	selector := SINFSelector{User: 0x11223344, Key: 2}
	innerKey := [16]byte{0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4}
	fixture := syntheticCurrentSINFFixture(t, selector.User, selector.Key, 88, innerKey)
	v3sinf, v3pack := syntheticCurrentSINFV3Fixture(t, selector, innerKey)
	model := syntheticLegacyModel()
	cases := []struct {
		name       string
		sinf, pack []byte
	}{
		{"v1", fixture.sinf, legacyModelPack(model)},
		{"v2", fixture.sinf, selectorBoundModelPack(t, selector)},
		{"v3", v3sinf, v3pack},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			input, sinfPath, output := filepath.Join(dir, "model.bin"), filepath.Join(dir, "app.sinf"), filepath.Join(dir, "keys.json")
			for name, data := range map[string][]byte{input: tc.pack, sinfPath: tc.sinf} {
				if err := os.WriteFile(name, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			result, err := ExportSINFKeys(input, sinfPath, output)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Models) != 1 {
				t.Fatal("missing key entry")
			}
			entry := result.Models[0]
			if entry.ModelKeyHex != hex.EncodeToString(model.key[:]) || entry.AppKeyHex != hex.EncodeToString(innerKey[:]) {
				t.Fatal("model and App keys are incorrect")
			}
			if result.SINFSelector == nil || *result.SINFSelector != selector || result.SINFSHA256 != digest(tc.sinf) {
				t.Fatal("SINF identity lost")
			}
			if !strings.Contains(result.ValidationScope, "no SINF signature") {
				t.Fatal("export overstates validation")
			}
			if entry.AppKeyUsage == nil || entry.AppKeyUsage.PageBytes != 4096 || entry.AppKeyUsage.KeyBits != 128 || !strings.Contains(entry.AppKeyUsage.PageIVSource, "PageRecord[16:32]") {
				t.Fatal("page IV metadata is incorrect")
			}
			if tc.name == "v3" {
				if entry.ModelKeyCipher.IVHex != "" || !strings.Contains(entry.ModelKeyCipher.Algorithm, "AES-128-ECB") || !strings.Contains(entry.AppKeyUsage.Source, "[24:40]") {
					t.Fatal("v3 described as CBC")
				}
			} else {
				// This fixture has nontrivial whitening and inputDecode tables.
				// Verify we export the decoded CBC IV, not raw priv bytes.
				if entry.ModelKeyCipher.Algorithm != "AES-128-CBC" || entry.ModelKeyCipher.IVHex != "00112233445566778899aabbccddeeff" || !strings.Contains(entry.AppKeyUsage.Source, "[8:24]") {
					t.Fatal("CBC IV or key location incorrect")
				}
			}
			data, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			var decoded ModelKeyExport
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(result, decoded) {
				t.Fatal("JSON differs from returned keys")
			}
		})
	}
}

func TestExportSINFKeysRegistryAndRejections(t *testing.T) {
	selector := SINFSelector{User: 1, Key: 2}
	inner := [16]byte{9, 8, 7, 6}
	fixture := syntheticCurrentSINFFixture(t, selector.User, selector.Key, 88, inner)
	for _, mode := range []string{"valid", "wrong-selector", "wrong-key", "ambiguous", "damaged-sinf", "empty-sinf", "missing-sinf", "directory-sinf", "malformed-model"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			sinfPath := filepath.Join(t.TempDir(), "app.sinf")
			output := filepath.Join(t.TempDir(), "keys.json")
			pack := selectorBoundModelPack(t, selector)
			sinf := append([]byte(nil), fixture.sinf...)
			if mode == "wrong-selector" {
				pack = selectorBoundModelPack(t, SINFSelector{User: 3, Key: 4})
			}
			if mode == "wrong-key" {
				pack[56] ^= 1
			}
			if mode == "malformed-model" {
				pack = []byte("invalid")
			}
			if mode == "damaged-sinf" {
				sinf[len(sinf)-1] ^= 1
			}
			if mode == "empty-sinf" {
				sinf = nil
			}
			if mode != "missing-sinf" && mode != "directory-sinf" {
				if err := os.WriteFile(sinfPath, sinf, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "directory-sinf" {
				sinfPath = dir
			}
			if err := os.WriteFile(filepath.Join(dir, "a.bin"), pack, 0o600); err != nil {
				t.Fatal(err)
			}
			other := selectorBoundModelPack(t, SINFSelector{User: 5, Key: 6})
			if mode == "ambiguous" {
				other = pack
			}
			if err := os.WriteFile(filepath.Join(dir, "b.bin"), other, 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := ExportSINFKeys(dir, sinfPath, output)
			if mode == "valid" {
				if err != nil {
					t.Fatal(err)
				}
				if len(result.Models) != 1 || result.Models[0].AppKeyHex != hex.EncodeToString(inner[:]) || *result.Models[0].Selector != selector {
					t.Fatal("wrong selected model")
				}
			} else {
				if err == nil || len(result.Models) != 0 {
					t.Fatal("invalid SINF/model combination returned keys")
				}
				if _, err := os.Stat(output); !os.IsNotExist(err) {
					t.Fatal("failed export wrote JSON")
				}
			}
		})
	}
}
