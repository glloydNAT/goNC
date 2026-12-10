package nc

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedArchiveMatchesDisk(t *testing.T) {
	diskBytes, err := os.ReadFile(ArchiveName)
	if err != nil {
		t.Fatalf("reading %s from disk: %v", ArchiveName, err)
	}
	if len(Archive) == 0 {
		t.Fatal("embedded Archive is empty")
	}
	if !bytes.Equal(Archive, diskBytes) {
		t.Fatalf("embedded Archive (%d bytes) differs from disk file (%d bytes)", len(Archive), len(diskBytes))
	}
}

func TestCopyArchiveFreshAndConflictPrompt(t *testing.T) {
	dir := t.TempDir()
	var errOut bytes.Buffer

	// Fresh copy succeeds without prompting.
	copied, dest, err := CopyArchive(dir, strings.NewReader(""), &errOut)
	if err != nil {
		t.Fatalf("CopyArchive fresh failed: %v", err)
	}
	if !copied {
		t.Fatal("expected copied=true on fresh directory")
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("reading copied file: %v", err)
	}
	if !bytes.Equal(got, Archive) {
		t.Fatal("copied file contents do not match embedded Archive")
	}

	// Write sentinel content to verify cancel preserves existing file.
	sentinel := []byte("existing-content")
	if err := os.WriteFile(dest, sentinel, 0o644); err != nil {
		t.Fatalf("writing sentinel: %v", err)
	}

	// Conflict with "n" cancels and preserves existing file.
	errOut.Reset()
	copied, _, err = CopyArchive(dir, strings.NewReader("n\n"), &errOut)
	if err != nil {
		t.Fatalf("CopyArchive cancel failed: %v", err)
	}
	if copied {
		t.Fatal("expected copied=false when user cancels")
	}
	if !strings.Contains(errOut.String(), "Warning:") || !strings.Contains(errOut.String(), "Overwrite?") {
		t.Fatalf("expected warning and prompt, got: %q", errOut.String())
	}
	afterCancel, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(afterCancel, sentinel) {
		t.Fatalf("cancel modified destination file: %v", err)
	}

	// Conflict with "y" overwrites file.
	errOut.Reset()
	copied, dest2, err := CopyArchive(dir, strings.NewReader("y\n"), &errOut)
	if err != nil {
		t.Fatalf("CopyArchive overwrite failed: %v", err)
	}
	if !copied {
		t.Fatal("expected copied=true when user confirms overwrite")
	}
	if dest2 != filepath.Join(dir, ArchiveName) {
		t.Fatalf("unexpected dest path: %s", dest2)
	}
	afterOverwrite, err := os.ReadFile(dest2)
	if err != nil || !bytes.Equal(afterOverwrite, Archive) {
		t.Fatalf("overwritten file does not match Archive: %v", err)
	}
}
