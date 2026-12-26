// Package gvisor describes how to use runsc, the program of gVisor.
//
// gVisor is a kernel that runs as a normal process. It handles the system calls of the programs in a sandbox itself, so an
// attacker needs a vulnerability in gVisor, and a second one in the kernel of the host, to get out. The package netns starts
// it, because it has to run in the namespaces of the session.
package gvisor

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	// Program is the name of the program that starts gVisor.
	Program = "runsc"
	// CompanionDirectory contains further programs that runsc starts. It is next to runsc.
	CompanionDirectory = "gvisor-bin"
	// container is the name of the only container. Each session has a state directory of its own.
	container = "pallium"
)

// Installation contains the locations of gVisor.
type Installation struct {
	// Runsc is the path of the program.
	Runsc string
	// Companions is the directory with the programs that runsc starts. It is empty if there is none, as in old releases.
	Companions string
}

// Find looks for gVisor. The replacements come from the global configuration.
func Find(replacements map[string]string) (Installation, error) {
	path, err := sysutil.LookupTool(Program, replacements)
	if err != nil {
		return Installation{}, err
	}
	installation := Installation{Runsc: path}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return Installation{}, err
	}
	for _, path := range []string{path, resolved} { // The same order as in runsc.
		directory := filepath.Join(filepath.Dir(path), CompanionDirectory)
		if info, err := os.Stat(directory); err == nil && info.IsDir() {
			installation.Companions = directory
			break
		}
	}
	return installation, nil
}

// Layout contains the paths that runsc uses. They are those in its own mount namespace.
type Layout struct {
	// Root becomes the root directory of the programs.
	Root string
	// Bundle is the directory with the configuration, see [Layout.Configuration].
	Bundle string
	// State is an empty directory, in which runsc stores what it has to know about the container.
	State string
}

// OwnDirectories contains the directories in which gVisor mounts its own file systems. The programs do not see what is there on
// the host.
var OwnDirectories = []string{"/dev", "/proc", "/sys"}

// ownDevices are those of the usual devices that gVisor provides itself.
var ownDevices = []string{
	"/dev/fd", "/dev/full", "/dev/null", "/dev/ptmx", "/dev/pts", "/dev/random", "/dev/shm", "/dev/stderr", "/dev/stdin", "/dev/stdout",
	"/dev/tty", "/dev/urandom", "/dev/zero",
}

// Covers says whether programs cannot see a file of the host because of its path. The path can be a pattern.
func Covers(path string) bool {
	path = filepath.Clean(path)
	return !slices.Contains(ownDevices, path) && slices.ContainsFunc(OwnDirectories, func(directory string) bool {
		return path == directory || strings.HasPrefix(path, directory+"/")
	})
}

// ConfigurationName is the name of the file in the directory Bundle that contains the result of [Layout.Configuration].
const ConfigurationName = "config.json"

// File says that a program gets a file that is open in the process of runsc.
type File struct {
	// Runsc and Program are the file descriptors in both of them.
	Runsc, Program int
}

// RunArgs returns the arguments for runsc that start gVisor together with the first program. The executable is the file
// descriptor of the program. It does not have to be in the root directory.
func (l Layout) RunArgs(executable int, files ...File) []string {
	args := []string{
		Program, "--root=" + l.State,
		// The control groups belong to the system, not to the session.
		"--ignore-cgroups",
		// The connections use the network of the session, with its routes and tunnels. The network stack of gVisor would need an
		// interface with addresses of its own.
		"--network=host",
		// The programs see changes to files by others at once, for example by "pallium cp" or by a session of the same virtual
		// user. They write to the files themselves instead of to a copy in memory.
		"--file-access=shared", "--overlay2=none",
		// Otherwise, gVisor would access the files from another mount namespace than the one in which the profile takes effect.
		// The kernel does not protect the places of mounts there, so programs could rename or delete files that the profile
		// excludes. This also leaves gVisor itself without access to the file system of the host.
		"--directfs=false",
		// Without this, they could not connect to the sockets that the profile makes available. The mounts determine which.
		"--host-uds=all",
		// The option --net-raw is missing on purpose. Only root could use raw sockets, for example for ping, but gVisor itself
		// would get access to a large part of the kernel, for example to packet sockets.
		"run", "--bundle=" + l.Bundle,
	}
	return append(append(args, fileArgs(executable, files)...), container)
}

// ExecArgs returns the arguments for runsc that start a further program. The process is the path of a file with the result of
// [Process.Encode].
func (l Layout) ExecArgs(process string, executable int, files ...File) []string {
	args := []string{Program, "--root=" + l.State, "exec", "--process=" + process}
	return append(append(args, fileArgs(executable, files)...), container)
}

func fileArgs(executable int, files []File) []string {
	args := []string{fmt.Sprintf("--exec-fd=%d", executable)}
	for _, file := range files {
		args = append(args, fmt.Sprintf("--pass-fd=%d:%d", file.Runsc, file.Program))
	}
	return args
}

// Process describes a program for runsc.
type Process struct {
	Args []string
	// UID, GID and Groups are the identity of the program. The standard files belong to it, too.
	UID, GID uint32
	Groups   []int
	// Capabilities are those of the program in gVisor, for example CAP_KILL.
	Capabilities []string
	// Terminal says that the standard files are a terminal, on which the program can control its jobs.
	Terminal bool
}

// Encode returns the description in the format of the Open Container Initiative (OCI). The program cannot get further
// privileges. It starts in the root directory without any environment variables.
func (p Process) Encode() ([]byte, error) { return json.Marshal(p.specification()) }

func (p Process) specification() processSpecification {
	list := append([]string{}, p.Capabilities...) // An empty list means none. Without a list, runsc would choose others.
	kept := []string{}
	if p.UID != 0 {
		kept = list // The program of any other user than root would lose them at once otherwise.
	}
	return processSpecification{
		Terminal: p.Terminal, User: userSpecification{UID: p.UID, GID: p.GID, AdditionalGIDs: p.Groups},
		Args: p.Args, Env: []string{}, Dir: "/", NoNewPrivileges: true,
		Capabilities: map[string][]string{
			"bounding": list, "effective": list, "permitted": list, "inheritable": kept, "ambient": kept,
		},
	}
}

// Configuration returns the content of the configuration file: the first program, and the environment for all of them.
func (l Layout) Configuration(first Process, hostname string) ([]byte, error) {
	// gVisor covers an empty /tmp by a directory in memory, unless something is mounted there.
	mounts := []mountSpecification{}
	temporary := filepath.Join(l.Root, "tmp")
	if info, err := os.Lstat(temporary); err == nil && info.IsDir() {
		mounts = append(mounts, mountSpecification{
			Destination: "/tmp", Type: "bind", Source: temporary, Options: []string{"rbind", "rw"},
		})
	}
	return json.Marshal(specification{
		Version: "1.0.0", Process: first.specification(), Root: rootSpecification{Path: l.Root}, Hostname: hostname, Mounts: mounts,
	})
}

// The following types are the parts of the OCI runtime specification that pallium uses.
type (
	specification struct {
		Version  string               `json:"ociVersion"`
		Process  processSpecification `json:"process"`
		Root     rootSpecification    `json:"root"`
		Hostname string               `json:"hostname,omitempty"`
		Mounts   []mountSpecification `json:"mounts"`
	}

	rootSpecification struct {
		Path string `json:"path"`
	}

	mountSpecification struct {
		Destination string   `json:"destination"`
		Type        string   `json:"type"`
		Source      string   `json:"source"`
		Options     []string `json:"options"`
	}

	processSpecification struct {
		Terminal        bool                `json:"terminal"`
		User            userSpecification   `json:"user"`
		Args            []string            `json:"args"`
		Env             []string            `json:"env"`
		Dir             string              `json:"cwd"`
		Capabilities    map[string][]string `json:"capabilities"`
		NoNewPrivileges bool                `json:"noNewPrivileges"`
	}

	userSpecification struct {
		UID            uint32 `json:"uid"`
		GID            uint32 `json:"gid"`
		AdditionalGIDs []int  `json:"additionalGids,omitempty"`
	}
)
