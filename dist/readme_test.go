package dist

import (
	"debug/elf"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// readBlock returns the first block of code in the given language below a heading of the README.
func readBlock(t *testing.T, heading, language string) string {
	t.Helper()
	readme, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(readme), "\n"+heading+"\n")
	_, block, found := strings.Cut(section, "\n```"+language+"\n")
	block, _, complete := strings.Cut(block, "\n```\n")
	if !ok || !found || !complete {
		t.Fatalf("the section %q of the README does not contain a block in the language %s", heading, language)
	}
	return block
}

// TestManualInstallation compiles pallium with the command in the README.
func TestManualInstallation(t *testing.T) {
	const output = " dist/bin/ "
	documented := readBlock(t, "### Manual Installation", "shell")
	directory := t.TempDir()
	command := strings.Replace(documented, output, " '"+directory+"/' ", 1)
	if !strings.Contains(documented, output) {
		t.Fatalf("the command %q creates other files than expected", documented)
	}
	cmd := exec.Command("sh", "-c", command)
	cmd.Dir = ".."
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", command, err, out)
	}
	path := filepath.Join(directory, "pallium")
	if out, err := exec.Command(path, "--help").CombinedOutput(); err != nil {
		t.Errorf("pallium --help: %v\n%s", err, out)
	}
	program, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer program.Close()
	if libraries, err := program.ImportedLibraries(); err != nil || len(libraries) > 0 {
		t.Errorf("the executable needs the libraries %q (%v)", libraries, err)
	}
}

// TestDocumentedProgram compiles the example for the Go package in the README.
func TestDocumentedProgram(t *testing.T) {
	directory := t.TempDir()
	source := filepath.Join(directory, "main.go")
	if err := os.WriteFile(source, []byte(readBlock(t, "## Go package", "go")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	// For the compiler, the file is a part of this module.
	overlay, err := json.Marshal(map[string]any{"Replace": map[string]string{filepath.Join(root, "examples/readme/main.go"): source}})
	if err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(directory, "overlay.json")
	if err := os.WriteFile(settings, overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-overlay", settings, "-o", filepath.Join(directory, "program"), "./examples/readme")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err := exec.Command("gofmt", "-l", source).CombinedOutput(); err != nil || len(out) > 0 {
		t.Errorf("the format of the example is not that of gofmt: %v\n%s", err, out)
	}
}
