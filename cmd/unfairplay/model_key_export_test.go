package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/DrWhax/unfairplay/pkg/fairplay"
)

func TestExportModelKeyCommand(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(dir, "model.bin")
	pack := make([]byte, 88+16*256)
	copy(pack, "FPSENR2\x00")
	binary.LittleEndian.PutUint32(pack[8:12], 2)
	binary.LittleEndian.PutUint32(pack[12:16], uint32(len(pack)))
	binary.LittleEndian.PutUint32(pack[48:52], 42)
	binary.LittleEndian.PutUint32(pack[52:56], 2)
	copy(pack[56:72], []byte("0123456789abcdef"))
	for i := 88; i < len(pack); i++ {
		pack[i] = byte((i - 88) % 256)
	}
	if err := os.WriteFile(input, pack, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(modelDirectoryEnvironment, dir)
	sinfPath := filepath.Join(dir, "app.sinf")
	if err := os.WriteFile(sinfPath, syntheticExportSINF(t, pack[56:72]), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"explicit", "saved-models", "with-sinf", "saved-with-sinf"} {
		t.Run(mode, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "keys.json")
			args := []string{"export-model-key", "--output", output}
			if mode == "explicit" || mode == "with-sinf" {
				args = append(args, "--model", input)
			}
			withSINF := mode == "with-sinf" || mode == "saved-with-sinf"
			if withSINF {
				args = append(args, "--sinf", sinfPath)
			}
			root := newRootCommand()
			var stdout bytes.Buffer
			root.SetOut(&stdout)
			root.SetArgs(args)
			if err := root.Execute(); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(output)
			if err != nil || !bytes.Equal(data, stdout.Bytes()) {
				t.Fatal("stdout and JSON differ")
			}
			var result fairplay.ModelKeyExport
			if err := json.Unmarshal(data, &result); err != nil {
				t.Fatal(err)
			}
			if len(result.Models) != 1 || result.Models[0].ModelKeyHex != "30313233343536373839616263646566" {
				t.Fatal("wrong exported key")
			}
			if withSINF {
				if result.Models[0].AppKeyHex != "e0e1e2e3e4e5e6e7e8e9eaebecedeeef" || result.Models[0].ModelKeyCipher.IVHex != "000102030405060708090a0b0c0d0e0f" {
					t.Fatal("App key or CBC IV missing from stdout")
				}
			} else if result.Models[0].AppKeyHex != "" || result.Models[0].ModelKeyCipher.IVHex != "" {
				t.Fatal("invented App key or IV without SINF")
			}
			// A failed export must not print a secret or replace the existing file.
			stdout.Reset()
			if err := root.Execute(); err == nil || stdout.Len() != 0 {
				t.Fatal("failed export printed keys")
			}
		})
	}
}

func TestExportModelKeyCommandArguments(t *testing.T) {
	for _, args := range [][]string{
		{"export-model-key", "unexpected"},
		{"export-model-key", "--model", filepath.Join(t.TempDir(), "missing.bin")},
	} {
		root := newRootCommand()
		var stdout bytes.Buffer
		root.SetOut(&stdout)
		root.SetArgs(args)
		if err := root.Execute(); err == nil || stdout.Len() != 0 {
			t.Fatal("invalid command printed keys")
		}
	}
	command := newExportModelKeyCommand()
	if got := command.Flags().Lookup("output").DefValue; got != "model-keys.json" {
		t.Fatalf("default output = %s", got)
	}
}

// A direct AES-CBC fixture independent of the export and provider code.
func syntheticExportSINF(t *testing.T, key []byte) []byte {
	t.Helper()
	atom := func(tag string, payload []byte) []byte {
		out := make([]byte, 8+len(payload))
		binary.BigEndian.PutUint32(out[:4], uint32(len(out)))
		copy(out[4:8], tag)
		copy(out[8:], payload)
		return out
	}
	app := make([]byte, 16)
	iv := make([]byte, 16)
	for i := range app {
		app[i] = byte(0xe0 + i)
		iv[i] = byte(i)
	}
	plain := atom("key ", app)
	plain = append(plain, atom("iviv", make([]byte, 16))...)
	plain = append(plain, atom("tmpr", make([]byte, 16))...)
	plain = append(plain, atom("righ", make([]byte, 80))...)
	plain = append(plain, atom("name", make([]byte, 256))...)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	encrypted := make([]byte, len(plain)-8)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(encrypted, plain[:len(plain)-8])
	priv := append(append(iv, encrypted...), make([]byte, 8)...)
	fields := atom("user", []byte{0, 0, 0, 42})
	fields = append(fields, atom("key ", []byte{0, 0, 0, 2})...)
	fields = append(fields, atom("priv", priv)...)
	return atom("sinf", atom("schi", fields))
}
