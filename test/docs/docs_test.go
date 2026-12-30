package docs

import (
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	content := strings.ReplaceAll(`# Title
Text
'''json
{"a": 1}
'''
## Properties
| Name  | Meaning |
|-------|---------|
| **b** | text    |
| c     | text    |

| Other | Table |
|-------|-------|
| d     | text  |
'''sh
# not a heading
'''
'''json
[
# not a heading either
]
'''
'''yaml
# not a heading either
- a
'''
### Nothing
`, "'''", "```")
	got, err := parse("doc/a.md", content)
	want := []Section{
		{Name: "doc/a.md"},
		{Name: "doc/a.md: Title", Profiles: []string{"{\"a\": 1}\n"}},
		{Name: "doc/a.md: Properties", Properties: []string{"b", "c"}, Profiles: []string{
			"[\n# not a heading either\n]\n", "# not a heading either\n- a\n",
		}},
		{Name: "doc/a.md: Nothing"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v (%v), want %+v", got, err, want)
	}
	if got, err := parse("a.md", "```json\n{}\n"); err == nil {
		t.Errorf("no error for a block without an end, got %+v", got)
	}
}

func TestProfile(t *testing.T) {
	const repository, section = "../..", "doc/examples.md: Virtual users"
	got, err := Profile(repository, section, "/home/you/Downloads", "/srv/shared", `"johndoe"`, `"jane"`)
	if err != nil || !strings.Contains(got, `[["/mnt", "/srv/shared"]]`) || !strings.Contains(got, `"virtuser": "jane"`) {
		t.Errorf("got %q (%v)", got, err)
	}
	for name, arguments := range map[string][]string{
		"unknown section":           {"doc/examples.md: Unknown"},
		"no profile":                {"README.md: CLI"},
		"several profiles":          {"doc/overview.md: File formats"},
		"value that does not exist": {section, "/home/me", "/srv"},
		"value that exists twice":   {section, "sandbox", "x", `"`, "'"},
		"half of a pair":            {section, "/home/you/Downloads"},
	} {
		if got, err := Profile(repository, arguments[0], arguments[1:]...); err == nil {
			t.Errorf("%s: no error, got %q", name, got)
		}
	}
	if got, err := Profiles(repository, "doc/overview.md: File formats"); err != nil || len(got) != 2 {
		t.Errorf("got the profiles %q (%v), want one for each format", got, err)
	}
	if _, err := Read(t.TempDir()); err == nil {
		t.Error("no error for a directory without documentation")
	}
}
