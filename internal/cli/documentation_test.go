package cli

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func readDocument(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile("../../" + path)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// TestDocumentedCommands makes sure that the README describes all commands and their options.
func TestDocumentedCommands(t *testing.T) {
	_, readme, _ := strings.Cut(readDocument(t, "README.md"), "\n## CLI\n")
	readme, _, _ = strings.Cut(readme, "\n## ")
	isDocumented := func(o option) bool {
		names := "--" + o.long
		if o.short != "" {
			names += "|-" + o.short
		}
		return regexp.MustCompile("[ `](" + names + ")[ `]").MatchString(readme)
	}
	for _, o := range mainSyntax(nil, nil, nil).options {
		if !isDocumented(o) {
			t.Errorf("the option --%s is not documented", o.long)
		}
	}
	for _, c := range commands() {
		if !strings.Contains(readme, "\n### "+c.name+"\n") {
			t.Errorf("the command %s is not documented", c.name)
		}
		for _, o := range c.options {
			if !isDocumented(o) {
				t.Errorf("the option --%s of the command %s is not documented", o.long, c.name)
			}
		}
	}
}

// TestDocumentedPrograms makes sure that the documentation contains the programs that the global configuration can replace.
func TestDocumentedPrograms(t *testing.T) {
	_, list, ok := strings.Cut(readDocument(t, "doc/overview.md"), "The name of each property is that of a program: ")
	list, _, complete := strings.Cut(list, ". ")
	if !ok || !complete {
		t.Fatal("the documentation does not contain the list")
	}
	documented := make(map[string]bool)
	for i, part := range strings.Split(list, "`") {
		if i%2 == 1 {
			documented[part] = true
		}
	}
	for _, name := range externalPrograms {
		if !documented[name] {
			t.Errorf("the program %s is not documented", name)
		}
		delete(documented, name)
	}
	for name := range documented {
		t.Errorf("the program %s is unknown", name)
	}
}
