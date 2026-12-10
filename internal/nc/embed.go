package nc

import (
	"bufio"
	_ "embed"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ArchiveName is the filename of the embedded netcat source archive.
const ArchiveName = "nc110.20180111.tar.xz"

// Archive holds the raw bytes of the embedded nc110.20180111.tar.xz archive.
//
//go:embed nc110.20180111.tar.xz
var Archive []byte

// CopyArchive writes the embedded nc110.20180111.tar.xz archive into destDir.
// If the destination file already exists, it prints a warning to errOut and
// prompts via in for confirmation to overwrite or cancel.
func CopyArchive(destDir string, in io.Reader, errOut io.Writer) (bool, string, error) {
	destPath := filepath.Join(destDir, ArchiveName)

	if _, err := os.Stat(destPath); err == nil {
		fmt.Fprintf(errOut, "Warning: %s already exists in %s.\nOverwrite? [y/N]: ", ArchiveName, destDir)
		reader := bufio.NewReader(in)
		line, readErr := reader.ReadString('\n')
		if readErr != nil && readErr != io.EOF {
			return false, destPath, fmt.Errorf("reading confirmation: %w", readErr)
		}
		answer := strings.ToLower(strings.TrimSpace(line))
		if answer != "y" && answer != "yes" {
			fmt.Fprintln(errOut, "Copy cancelled.")
			return false, destPath, nil
		}
	} else if !os.IsNotExist(err) {
		return false, destPath, fmt.Errorf("checking %s: %w", destPath, err)
	}

	if err := os.WriteFile(destPath, Archive, 0o644); err != nil {
		return false, destPath, fmt.Errorf("writing %s: %w", destPath, err)
	}
	return true, destPath, nil
}
