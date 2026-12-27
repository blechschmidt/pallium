package dist

import (
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestManualInstallation compiles pallium with the command in the README.
func TestManualInstallation(t *testing.T) {
	readme, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile("(?s)\n### Manual Installation\n.*?\n```shell\n(.*?)\n```\n").FindSubmatch(readme)
	if match == nil {
		t.Fatal("the README does not contain a command")
	}
	const output = " dist/bin/ "
	directory := t.TempDir()
	command := strings.Replace(string(match[1]), output, " '"+directory+"/' ", 1)
	if !strings.Contains(string(match[1]), output) {
		t.Fatalf("the command %q creates other files than expected", match[1])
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
