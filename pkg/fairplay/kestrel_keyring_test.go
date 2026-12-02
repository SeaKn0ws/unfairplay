package fairplay

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func directKestrelModel(t *testing.T, user uint32) []byte {
	t.Helper()
	pack := selectorBoundModelPack(t, SINFSelector{User: user, Key: 8})
	clear(pack[72:88])
	for i := 88; i < len(pack); i++ {
		pack[i] = byte((i - 88) % 256)
	}
	return pack
}

func TestKestrelKeyringExport(t *testing.T) {
	dir := t.TempDir()
	input, output := filepath.Join(dir, "model.bin"), filepath.Join(dir, "output.keyring")
	pack := directKestrelModel(t, 123)
	if err := os.WriteFile(input, pack, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := ExportKestrelKeyring(input, "", output)
	if err != nil || result.Entries != 1 {
		t.Fatalf("export: %+v %v", result, err)
	}
	data, err := os.ReadFile(output)
	if err != nil || !bytes.Contains(data, []byte(fmt.Sprintf("0000007b 00000008 %x\n", pack[56:72]))) {
		t.Fatal("keyring did not retain exact model selectors and key")
	}
	info, err := os.Stat(output)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("keyring must be private")
	}
	if _, err := ExportKestrelKeyring(input, "", output); err == nil {
		t.Fatal("overwrote keyring")
	}
	after, _ := os.ReadFile(output)
	if !bytes.Equal(data, after) {
		t.Fatal("changed existing output")
	}
	if _, err := ExportKestrelKeyring(input, "", ""); err == nil {
		t.Fatal("accepted empty destination")
	}
}

func TestKestrelKeyringRejectsLossyModels(t *testing.T) {
	selector := SINFSelector{User: 123, Key: 8}
	_, v3 := syntheticCurrentSINFV3Fixture(t, selector, [16]byte{1})
	whitened := directKestrelModel(t, 123)
	whitened[72] = 1
	table := directKestrelModel(t, 123)
	table[88], table[89] = table[89], table[88]
	for _, pack := range [][]byte{whitened, table, legacyModelPack(syntheticLegacyModel()), v3} {
		dir := t.TempDir()
		input, output := filepath.Join(dir, "model.bin"), filepath.Join(dir, "output.keyring")
		if err := os.WriteFile(input, pack, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ExportKestrelKeyring(input, "", output); err == nil {
			t.Fatal("accepted a model not representable by a direct key")
		}
		if _, err := os.Stat(output); !os.IsNotExist(err) {
			t.Fatal("failed export published output")
		}
	}
}

func TestKestrelKeyringRegistryBounds(t *testing.T) {
	for _, count := range []int{2, 65} {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < count; i++ {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%03d.bin", i)), directKestrelModel(t, uint32(i)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		output := filepath.Join(t.TempDir(), "keyring")
		result, err := ExportKestrelKeyring(dir, "", output)
		if count == 2 && (err != nil || result.Entries != count) || count > 64 && err == nil {
			t.Fatalf("count %d: %+v %v", count, result, err)
		}
	}
	var out bytes.Buffer
	model, err := parseCurrentSINFModel(directKestrelModel(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[SINFSelector]bool)
	if err := appendKestrelEntry(&out, model, seen); err != nil {
		t.Fatal(err)
	}
	if err := appendKestrelEntry(&out, model, seen); err == nil {
		t.Fatal("duplicate selector accepted")
	}
}
