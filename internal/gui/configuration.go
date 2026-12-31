package gui

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// configurationName is the name of a file in which Xpra finds options. In the same directory, there can be a directory
	// configurationParts with further ones. The order in which Xpra reads them depends on its version.
	configurationName  = "xpra.conf"
	configurationParts = "conf.d"
	// optionCharacters are those in the names of options.
	optionCharacters = "abcdefghijklmnopqrstuvwxyz0123456789-_"
)

// option is a line in the configuration of Xpra.
type option struct{ name, value string }

var (
	// commonOptions keep Xpra from doing anything else than showing the windows of the session. Apart from this, the configuration
	// of the system and that of the user apply, for example to the clipboard. Versions that do not know an option only write a
	// warning, which nobody sees.
	commonOptions = []option{
		// The configuration of a system can contain programs that belong to every session.
		{"start", ""}, {"start-child", ""}, {"start-late", ""}, {"start-child-late", ""},
		{"start-after-connect", ""}, {"start-child-after-connect", ""}, {"start-on-connect", ""}, {"start-child-on-connect", ""},
		{"start-on-disconnect", ""}, {"start-child-on-disconnect", ""}, {"start-on-last-client-exit", ""},
		{"start-child-on-last-client-exit", ""}, {"start-new-commands", "no"},
		// The session determines when the server starts and ends.
		{"exit-with-children", "no"}, {"exit-with-client", "no"}, {"exit-with-windows", "no"},
		{"idle-timeout", "0"}, {"server-idle-timeout", "0"}, {"use-display", "no"}, {"chdir", ""},
		// The programs use the property "audio" instead.
		{"audio", "no"}, {"pulseaudio", "no"}, {"speaker", "disabled"}, {"microphone", "disabled"},
		// Although there is no sound, version 3 would delay the content of the windows for it. While an image waits, a change of its window
		// can release its memory, which ends the server.
		{"av-sync", "no"},
		// OpenGL could only make this faster, but with a software renderer, version 6.4 shows no content in windows that can be transparent,
		// such as those of browsers. Xpra itself can have switched it on in the configuration of the user, where it saves the result of an
		// earlier check. Without this setting, the check would delay the start of every session.
		{"opengl", "no"},
		// Everything else would only be useful for a server on another computer, or give programs access to the host.
		{"auth", "none"}, {"encryption", ""}, {"tcp-encryption", ""}, {"mdns", "no"}, {"html", "off"}, {"http", "no"},
		{"ssh-upgrade", "no"}, {"ssl-upgrade", "no"}, {"websocket-upgrade", "no"}, {"systemd-run", "no"}, {"start-via-proxy", "no"},
		{"reconnect", "no"}, {"remote-logging", "no"}, {"dbus", "no"}, {"dbus-launch", "no"}, {"dbus-control", "no"},
		{"notifications", "no"}, {"webcam", "no"},
		{"printing", "no"}, {"file-transfer", "no"}, {"open-files", "no"}, {"open-url", "no"}, {"forward-xdg-open", "no"},
		{"splash", "no"}, {"tray", "no"}, // The client does not need an icon of its own.
		{"windows", "yes"}, {"title", "@title@ (pallium)"},
	}
	serverOptions = []option{
		{"bind", serverDirectory + "/" + socketName}, {"socket-dir", serverDirectory}, {"socket-dirs", serverDirectory},
		{"log-dir", serverDirectory},
	}
	clientOptions = []option{
		{"bind", "none"}, {"socket-dir", clientDirectory + "/client"}, {"socket-dirs", clientDirectory + "/client"},
	}
	// unsuitableOptions are those of the user for other servers, which do not have a value that switches them off. In addition, there
	// are those that begin with unsuitablePrefix, for addresses that do not exist in the network of the server.
	unsuitableOptions = []string{"register", "sessions-dir"}
)

const unsuitablePrefix = "bind-"

// userConfiguration returns the options in the files with which the user has configured Xpra. Those with several values are lists.
func (n *nested) userConfiguration() (map[string][]string, error) {
	result := make(map[string][]string)
	if n.Owner.UID == 0 {
		return result, nil // Xpra does not read the files of root either.
	}
	env := n.Owner.Environment(os.Environ())
	home, parent := sysutil.Variable(env, "HOME"), sysutil.Variable(env, "XDG_CONFIG_HOME")
	if parent == "" {
		parent = filepath.Join(home, ".config")
	}
	err := n.Owner.Act(func() error {
		for _, directory := range []string{filepath.Join(parent, "xpra"), filepath.Join(home, ".xpra")} {
			var paths []string
			entries, _ := os.ReadDir(filepath.Join(directory, configurationParts)) // sorted; most users do not have any
			for _, entry := range entries {
				if strings.HasSuffix(entry.Name(), ".conf") {
					paths = append(paths, filepath.Join(directory, configurationParts, entry.Name()))
				}
			}
			for _, path := range append(paths, filepath.Join(directory, configurationName)) {
				content, err := sysutil.ReadRegularFile(path, maxFile)
				if err != nil {
					return err
				}
				maps.Copy(result, parseConfiguration(string(content))) // This replaces the whole list from another file.
			}
		}
		return nil
	})
	maps.DeleteFunc(result, func(name string, _ []string) bool {
		return strings.HasPrefix(name, unsuitablePrefix) || slices.Contains(unsuitableOptions, name)
	})
	return result, err
}

// parseConfiguration returns the options in a file with their values, as Xpra would do it.
func parseConfiguration(content string) map[string][]string {
	result := make(map[string][]string)
	text := "" // A backslash at the end of a line means that the option continues in the next one.
	add := func() {
		name, value, found := strings.Cut(text, "=")
		text = ""
		if name = strings.TrimSpace(name); found && name != "" && strings.Trim(name, optionCharacters) == "" {
			result[name] = append(result[name], strings.TrimRight(strings.TrimSpace(value), ` \`))
		}
	}
	for line := range strings.FieldsFuncSeq(content, func(r rune) bool { return r == '\n' || r == '\r' }) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		line, continues := strings.CutSuffix(line, `\`)
		text += line
		if continues {
			text += " "
		} else {
			add()
		}
	}
	add()
	return result
}

// writeConfiguration writes the only configuration file for one part of Xpra. The options replace those of the user.
func writeConfiguration(directory string, settings map[string][]string, options []option) error {
	settings = maps.Clone(settings)
	for _, o := range options {
		settings[o.name] = []string{o.value}
	}
	var content strings.Builder
	for _, name := range slices.Sorted(maps.Keys(settings)) {
		for _, value := range settings[name] {
			fmt.Fprintf(&content, "%s = %s\n", name, value)
		}
	}
	return writeFile(filepath.Join(directory, configurationName), []byte(content.String()), nil)
}
