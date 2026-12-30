// Package docs reads the examples and tables in the documentation of pallium, so that the tests use exactly what
// users find there.
package docs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Section is a part of a Markdown file between two headings.
type Section struct {
	Name       string   // the path of the file and the heading, such as "README.md: Examples"
	Profiles   []string // the content of all code blocks in JSON or YAML format
	Properties []string // the first column of all tables that describe properties
}

// matrix is a file about the development of pallium. It does not contain anything for users.
const matrix = "porting-matrix.md"

var tableRow = regexp.MustCompile(`^\| *(\S+) *\|`)

// Read returns the sections of all Markdown files that describe pallium. The argument is the root directory of the repository.
func Read(repository string) ([]Section, error) {
	files, err := filepath.Glob(filepath.Join(repository, "doc", "*.md"))
	if err != nil {
		return nil, err
	}
	paths := []string{"README.md"}
	for _, file := range files {
		if name := filepath.Base(file); name != matrix {
			paths = append(paths, filepath.Join("doc", name))
		}
	}
	if len(paths) == 1 {
		return nil, errors.New("the directory doc does not contain any documentation")
	}
	var sections []Section
	for _, path := range paths {
		content, err := os.ReadFile(filepath.Join(repository, path))
		if err != nil {
			return nil, err
		}
		parsed, err := parse(path, string(content))
		if err != nil {
			return nil, err
		}
		sections = append(sections, parsed...)
	}
	return sections, nil
}

// parse returns the sections of a file. The first one contains everything before the first heading.
func parse(path, content string) ([]Section, error) {
	var sections []Section
	current := Section{Name: path}
	inBlock, isProfile, inTable := false, false, false
	for line := range strings.Lines(content) {
		if fence, ok := strings.CutPrefix(line, "```"); ok {
			inBlock = !inBlock
			language := strings.TrimSpace(fence)
			if isProfile = language == "json" || language == "yaml"; isProfile {
				current.Profiles = append(current.Profiles, "")
			}
			continue
		}
		if inBlock {
			if isProfile {
				current.Profiles[len(current.Profiles)-1] += line
			}
			continue
		}
		if heading := strings.TrimLeft(line, "#"); heading != line {
			sections = append(sections, current)
			current = Section{Name: path + ": " + strings.TrimSpace(heading)}
		}
		row := tableRow.FindStringSubmatch(line)
		switch {
		case row == nil:
			inTable = false
		case row[1] == "Name":
			inTable = true
		case inTable && !strings.HasPrefix(row[1], "-"):
			current.Properties = append(current.Properties, strings.Trim(row[1], "*"))
		}
	}
	if inBlock {
		return nil, fmt.Errorf("%s: a code block has no end", path)
	}
	return append(sections, current), nil
}

// Profile returns the only profile in a section with the given name. The arguments after it are pairs: a value of the example that
// each user has to change, such as a path, and the one that takes its place. It is an error if the profile does not contain
// such a value exactly once, because the test would not use what the documentation describes then.
func Profile(repository, name string, replacements ...string) (string, error) {
	profiles, err := Profiles(repository, name)
	if err != nil {
		return "", err
	}
	if count := len(profiles); count != 1 {
		return "", fmt.Errorf("the section %q contains %d profiles", name, count)
	}
	return Replace(profiles[0], replacements...)
}

// Profiles returns all profiles in a section with the given name.
func Profiles(repository, name string) ([]string, error) {
	sections, err := Read(repository)
	if err != nil {
		return nil, err
	}
	index := slices.IndexFunc(sections, func(s Section) bool { return s.Name == name })
	if index < 0 {
		return nil, fmt.Errorf("the documentation has no section with the name %q", name)
	}
	return sections[index].Profiles, nil
}

// Replace replaces values in a profile that is a part of another file, see [Profile].
func Replace(profile string, replacements ...string) (string, error) {
	if len(replacements)%2 != 0 {
		return "", errors.New("a replacement is missing")
	}
	for pair := range slices.Chunk(replacements, 2) {
		if count := strings.Count(profile, pair[0]); count != 1 {
			return "", fmt.Errorf("the profile contains %q %d times:\n%s", pair[0], count, profile)
		}
	}
	return strings.NewReplacer(replacements...).Replace(profile), nil
}
