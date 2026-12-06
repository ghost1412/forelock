// Package readcap reads a file, but refuses one larger than a limit, so a
// hostile or mistaken file cannot make a command allocate gigabytes.
package readcap

import (
	"fmt"
	"io"
	"os"
)

// File returns the contents of path, or an error if it holds more than max
// bytes.
func File(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return data, nil
}
