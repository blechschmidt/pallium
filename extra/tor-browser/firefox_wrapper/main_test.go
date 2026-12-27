package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseArguments(t *testing.T) {
	const directory = "/usr/lib/firefox"
	browser := []string{"firefox"}
	for name, test := range map[string]struct {
		args []string
		want arguments
	}{
		"defaults": {nil, arguments{installDir: directory, command: browser}},
		"settings": {
			[]string{"-s", "network.dns.disabled", "false", "--setting", "network.proxy.type", "0", "--setting=a", "-s", "-s", "a", "last"},
			arguments{settings: map[string]any{"network.dns.disabled": false, "network.proxy.type": json.Number("0"), "a": "last"}, installDir: directory, command: browser},
		},
		"directory":        {[]string{"-d", "/opt/tor"}, arguments{installDir: "/opt/tor", command: browser}},
		"long option":      {[]string{"--install-dir", "/opt/tor"}, arguments{installDir: "/opt/tor", command: browser}},
		"with equals sign": {[]string{"--install-dir=/opt/a=b"}, arguments{installDir: "/opt/a=b", command: browser}},
		"command": { // Everything after its name belongs to the command.
			[]string{"-d", "/x", "torbrowser-launcher", "-s", "a", "--help"},
			arguments{installDir: "/x", command: []string{"torbrowser-launcher", "-s", "a", "--help"}},
		},
		"separator":              {[]string{"--", "-odd", "name"}, arguments{installDir: directory, command: []string{"-odd", "name"}}},
		"only the separator":     {[]string{"-d", "/x", "--"}, arguments{installDir: "/x", command: browser}},
		"command with equals":    {[]string{"env", "A=1", "firefox"}, arguments{installDir: directory, command: []string{"env", "A=1", "firefox"}}},
		"help":                   {[]string{"-h", "-x"}, arguments{installDir: directory, command: browser, help: true}},
		"help after an argument": {[]string{"-d", "/x", "--help"}, arguments{installDir: "/x", command: browser, help: true}},
	} {
		if test.want.settings == nil {
			test.want.settings = map[string]any{}
		}
		if got, err := parseArguments(test.args); err != nil || !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %+v (%v), want %+v", name, got, err, test.want)
		}
	}
	for want, args := range map[string][]string{
		"the option -s requires a name and a value":        {"-s", "a"},
		"the option --setting requires a name and a value": {"-d", "/x", "--setting"},
		"the option --install-dir requires a directory":    {"--install-dir"},
		"unknown option -x":                                {"-x"},
		"unknown option --unknown":                         {"-s", "a", "b", "--unknown=1", "firefox"},
	} {
		if got, err := parseArguments(args); err == nil || err.Error() != want {
			t.Errorf("%q: got %+v and the error %v, want %q", args, got, err, want)
		}
	}
}

func TestParseValue(t *testing.T) {
	number := func(text string) any { return json.Number(text) }
	for text, want := range map[string]any{
		"5": number("5"), "-1": number("-1"), "+7": number("7"), " 12 ": number("12"), "007": number("7"), "123456789012345678901": number("123456789012345678901"),
		"true": true, "FALSE": false, "True": true, `"5"`: "5", "'true'": "true", `""`: "", "'": "'", `"a'`: `"a'`, "1.5": "1.5", "0x10": "0x10", "1 2": "1 2", "": "", "text": "text",
	} {
		if got := parseValue(text); got != want {
			t.Errorf("%q: got %T %v, want %T %v", text, got, got, want, want)
		}
	}
}

func TestAddSettings(t *testing.T) {
	settings := map[string]any{"a": parseValue("5"), "b": parseValue("true"), "c": parseValue(`"<&>"`)}
	const added = `"a":{"Value":5,"Status":"user"},"b":{"Value":true,"Status":"user"},"c":{"Value":"<&>","Status":"user"}`
	for name, test := range map[string]struct{ content, want string }{
		"no file":        {"", `{"policies":{"Preferences":{` + added + `}}}`},
		"empty document": {"{}", `{"policies":{"Preferences":{` + added + `}}}`},
		"null":           {`{"policies":null}`, `{"policies":{"Preferences":{` + added + `}}}`},
		"other policies": {
			`{"x": [1.50], "policies": {"DisableTelemetry": true, "Preferences": {"a": {"Value": 1, "Status": "locked"}, "z": 1}}}`,
			`{"x":[1.50],"policies":{"DisableTelemetry":true,"Preferences":{` + added + `,"z":1}}}`,
		},
	} {
		got, err := addSettings([]byte(test.content), settings)
		var gotValue, wantValue any
		if err == nil {
			err = json.Unmarshal(got, &gotValue)
		}
		if err := json.Unmarshal([]byte(test.want), &wantValue); err != nil {
			t.Fatal(err)
		}
		if err != nil || !reflect.DeepEqual(gotValue, wantValue) {
			t.Errorf("%s: got %s (%v), want %s", name, got, err, test.want)
		}
	}
	for _, content := range []string{"{", "[]", `{"policies": []}`, `{"policies": {"Preferences": 5}}`} {
		if got, err := addSettings([]byte(content), settings); err == nil {
			t.Errorf("%s: got %s instead of an error", content, got)
		}
	}
}

func TestNewOverlay(t *testing.T) {
	directory := t.TempDir()
	settings := map[string]any{"a": "b"}
	const only = `{"policies":{"Preferences":{"a":{"Value":"b","Status":"user"}}}}`
	got, err := newOverlay(directory, "distribution/policies.json", settings)
	if err != nil || string(got.Content) != only || string(got.Directory) != directory || string(got.Name) != "distribution/policies.json" {
		t.Errorf("got %+v (%v)", got, err)
	}
	path := filepath.Join(directory, "policies.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newOverlay(directory, "policies.json", settings); err == nil || !strings.HasPrefix(err.Error(), "cannot understand the existing policies in "+path) {
		t.Errorf("got the error %v for an invalid file", err)
	}
	if err := os.Truncate(path, maxPolicies+1); err != nil {
		t.Fatal(err)
	}
	if _, err := newOverlay(directory, "policies.json", settings); err == nil || !strings.HasPrefix(err.Error(), path+" has more than ") {
		t.Errorf("got the error %v for a huge file", err)
	}
}

func TestOverlays(t *testing.T) {
	installation, system := t.TempDir(), t.TempDir()
	defer func(original string) { systemDirectory = original }(systemDirectory)
	systemDirectory = system
	check := func(want ...string) {
		t.Helper()
		result, err := overlays(installation, map[string]any{"a": "b"})
		var got []string
		for _, o := range result {
			got = append(got, filepath.Join(string(o.Directory), string(o.Name)))
		}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("got the files %q (%v), want %q", got, err, want)
		}
	}
	check(installation + "/distribution/policies.json")
	if err := os.WriteFile(system+"/policies.json", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(installation+"/distribution/policies.json", system+"/policies.json")
	if err := os.WriteFile(system+"/policies.json", []byte("["), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := overlays(installation, nil); err == nil || !strings.Contains(err.Error(), system) {
		t.Errorf("got the error %v for an invalid file of the system", err)
	}
}

func TestInstallationErrors(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for directory, want := range map[string]string{
		"/missing": "cannot find the installation of Firefox. The option -d sets its directory: ", file: file + " is not the directory of an installation of Firefox",
	} {
		if status, err := run([]string{"-d", directory}); status != 1 || err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s: got the status %d and the error %v, want %q", directory, status, err, want)
		}
	}
}
