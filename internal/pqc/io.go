package pqc

import (
	"io"
	"os"
)

// ReadInput reads all of the named file, or standard input if path is "" or "-".
func ReadInput(path string) ([]byte, error) {
	if path == "" || path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

// WriteOutput writes data to the named file, creating it with perm if needed,
// or to standard output if path is "" or "-".
func WriteOutput(path string, data []byte, perm os.FileMode) error {
	if path == "" || path == "-" {
		_, err := os.Stdout.Write(data)
		return err
	}
	return os.WriteFile(path, data, perm)
}
