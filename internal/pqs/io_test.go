package pqs

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestReadAndWriteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	want := []byte{0, 1, 2, 0xff}
	if err := WriteOutput(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadInput(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("read % x, want % x", got, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("the file was created with mode %o, want 600", perm)
	}

	if _, err := ReadInput(filepath.Join(t.TempDir(), "missing")); !os.IsNotExist(err) {
		t.Errorf("missing file: error %v, want a not-exist error", err)
	}
}

// "-" and "" mean standard input and standard output.
func TestReadAndWriteStandardStreams(t *testing.T) {
	for _, name := range []string{"-", ""} {
		file, err := os.Create(filepath.Join(t.TempDir(), "stream"))
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()

		stdin, stdout := os.Stdin, os.Stdout
		os.Stdout = file
		err = WriteOutput(name, message, 0o600)
		os.Stdout = stdout
		if err != nil {
			t.Fatal(err)
		}

		if _, err := file.Seek(0, 0); err != nil {
			t.Fatal(err)
		}
		os.Stdin = file
		got, err := ReadInput(name)
		os.Stdin = stdin
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, message) {
			t.Errorf("path %q: read %q, want %q", name, got, message)
		}
	}
}
