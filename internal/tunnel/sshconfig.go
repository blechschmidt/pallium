package tunnel

import (
	"context"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/ipc"
	"github.com/blechschmidt/pallium/internal/netns"
)

const (
	// copiesDirectory contains the copies of files in the namespaces of a hop.
	copiesDirectory = "/etc/pallium-files"
	// secretMode is the mode of a file that can contain a secret, so only its owner can read it.
	secretMode = 0o600
	// maxConfigSize limits the size of a configuration file.
	maxConfigSize = 1 << 20
	// maxIncludeDepth is the limit of ssh for configuration files that include others.
	maxIncludeDepth = 16
)

// The configuration files of ssh for all users. Some distributions keep their own settings in the second one.
var sshSystemConfigs = []string{"/etc/ssh/ssh_config", "/usr/etc/ssh/ssh_config"}

// sshSystemDirectory is the directory to which relative paths in these files refer.
const sshSystemDirectory = "/etc/ssh"

// File is a file with the content that it had when its owner was checked.
type File struct {
	Path    ipc.Bytes
	Content []byte
}

// TrustedFiles returns the files that programs of the given hops would not accept in the user namespace of a session
// without root privileges. There, the files of root seem to belong to nobody, because root has no ID in the namespace. ssh
// refuses to use a configuration file if someone else than the user or root could have changed it.
//
// Only the front end sees the owners of the files, so it has to call the function.
func TrustedFiles(chain []hops.Hop) []File {
	search := sshConfigSearch{visited: make(map[string]bool)}
	for _, hop := range chain {
		if hop, ok := hop.(*hops.SSH); ok {
			search.addAll(hop.Args)
		}
	}
	return search.files
}

// replaceFiles makes the programs in the namespaces of the hop see copies of the files that belong to the user. Only this user
// can read them, because the files can contain secrets.
func (c Config) replaceFiles(ctx context.Context, files []File) error {
	copies, mounts := make(map[string]netns.File), []netns.Mount{}
	for i, file := range files {
		path := filepath.Join(copiesDirectory, strconv.Itoa(i))
		copies[path] = netns.File{Content: file.Content, Mode: secretMode}
		mounts = append(mounts, netns.Mount{Source: path, Target: string(file.Path)})
	}
	if err := c.Set.ReplaceFiles(ctx, copies); err != nil {
		return err
	}
	return c.Set.Mount(ctx, mounts)
}

// sshConfigSearch finds the configuration files of ssh that belong to root.
type sshConfigSearch struct {
	home    string // the home directory of the user, as far as ssh is concerned
	visited map[string]bool
	files   []File
}

// addAll adds the files that ssh reads if it has the given arguments.
func (s *sshConfigSearch) addAll(args []string) {
	if s.home == "" {
		if entry, err := user.LookupId(strconv.Itoa(os.Getuid())); err == nil {
			s.home = entry.HomeDir
		}
	}
	directory := filepath.Join(s.home, ".ssh")
	for i, arg := range args {
		path, found := strings.CutPrefix(arg, "-F")
		if path == "" && i+1 < len(args) {
			path = args[i+1]
		}
		if absolute, err := filepath.Abs(path); found && path != "" && err == nil {
			s.add(absolute, directory, 0)
		}
	}
	s.add(filepath.Join(directory, "config"), directory, 0)
	for _, path := range sshSystemConfigs {
		s.add(path, sshSystemDirectory, 0)
	}
}

// add adds a configuration file and those that it includes, also for other servers, because ssh checks all of them.
// Relative paths refer to the given directory. If a file cannot be read, ssh reports the error.
func (s *sshConfigSearch) add(path, directory string, depth int) {
	if s.visited[path] || depth > maxIncludeDepth {
		return
	}
	s.visited[path] = true
	content, trusted, err := readConfig(path)
	if err != nil {
		return
	}
	if trusted {
		s.files = append(s.files, File{ipc.Bytes(path), content})
	}
	for _, pattern := range sshIncludes(string(content)) {
		if rest, ok := strings.CutPrefix(pattern, "~/"); ok {
			pattern = filepath.Join(s.home, rest)
		} else if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(directory, pattern)
		}
		included, err := filepath.Glob(pattern)
		if err != nil {
			continue // ssh does not know this pattern either.
		}
		for _, path := range included {
			s.add(path, directory, depth+1)
		}
	}
}

// readConfig returns the content of a file, and says whether only root can change it.
func readConfig(path string) (content []byte, trusted bool, err error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // It could be a named pipe.
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxConfigSize {
		return nil, false, nil
	}
	content, err = io.ReadAll(io.LimitReader(file, maxConfigSize))
	return content, isControlledByRoot(info.Sys().(*syscall.Stat_t).Uid, info.Mode()), err
}

// isControlledByRoot says whether only root can change a file with the given owner and permissions.
func isControlledByRoot(owner uint32, mode os.FileMode) bool {
	const byOthers = 0o022
	return owner == 0 && mode&byOthers == 0
}

// sshIncludes returns the patterns of the files that a configuration file includes.
func sshIncludes(content string) []string {
	var patterns []string
	for line := range strings.Lines(content) {
		line = strings.TrimSpace(line)
		end := strings.IndexAny(line, " \t=")
		if end >= 0 && strings.EqualFold(line[:end], "Include") {
			arguments := strings.TrimLeft(line[end:], " \t")
			patterns = append(patterns, splitArguments(strings.TrimPrefix(arguments, "="))...)
		}
	}
	return patterns
}

// splitArguments splits the arguments of an option in a configuration file of ssh. They can be in quotation marks.
func splitArguments(text string) []string {
	var arguments []string
	for {
		text = strings.TrimLeft(text, " \t")
		if text == "" || text[0] == '#' {
			return arguments
		}
		separators := " \t"
		if text[0] == '"' || text[0] == '\'' {
			separators, text = text[:1], text[1:]
		}
		end := strings.IndexAny(text, separators)
		if end < 0 {
			return append(arguments, text)
		}
		arguments, text = append(arguments, text[:end]), text[end+1:]
	}
}
