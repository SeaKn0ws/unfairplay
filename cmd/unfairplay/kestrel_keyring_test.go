package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestKestrelKeyringCommand(t *testing.T) {
	dir := t.TempDir()
	pack := make([]byte, 4184)
	copy(pack, "FPSENR2\x00")
	binary.LittleEndian.PutUint32(pack[8:], 2)
	binary.LittleEndian.PutUint32(pack[12:], uint32(len(pack)))
	binary.LittleEndian.PutUint32(pack[48:], 42)
	binary.LittleEndian.PutUint32(pack[52:], 2)
	copy(pack[56:72], "0123456789abcdef")
	for i := 88; i < len(pack); i++ {
		pack[i] = byte((i - 88) % 256)
	}
	model, sinf := filepath.Join(dir, "model.bin"), filepath.Join(dir, "test.sinf")
	if err := os.WriteFile(model, pack, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sinf, syntheticExportSINF(t, pack[56:72]), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, withSINF := range []bool{false, true} {
		output := filepath.Join(t.TempDir(), "test.keyring")
		args := []string{"export-model-key", "--format", "kestrel-keyring", "--model", model, "--output", output}
		if withSINF {
			args = append(args, "--sinf", sinf)
		}
		root := newRootCommand()
		var stdout bytes.Buffer
		root.SetOut(&stdout)
		root.SetArgs(args)
		if err := root.Execute(); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(stdout.Bytes(), []byte("30313233343536373839616263646566")) || !bytes.Contains(stdout.Bytes(), []byte(`"entries":1`)) {
			t.Fatal("unexpected public summary")
		}
	}
	root := newRootCommand()
	root.SetArgs([]string{"export-model-key", "--format", "unknown"})
	if err := root.Execute(); err == nil {
		t.Fatal("invalid format accepted")
	}
}
