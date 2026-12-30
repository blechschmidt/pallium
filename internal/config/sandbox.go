package config

import (
	"encoding/json/jsontext"
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/jsonconf"
)

const (
	defaultHostname = "pallium"
	// DefaultSkeleton is the directory with the files that new users of the system get.
	DefaultSkeleton = "/etc/skel"
)

// Sandbox describes how a session is isolated from the rest of the system.
type Sandbox struct {
	// VirtualUser gives the applications a home directory of their own. If it is nil, they use the one of the real
	// user. A virtual user also restricts the file system in the same way as Paths.
	VirtualUser *VirtualUser
	// Paths restricts the access to the file system. If it and VirtualUser are nil, all files are accessible.
	Paths *Paths
	// User is the name of the user of the system who runs the applications. This requires root privileges. By default, the
	// user who starts the session also runs the applications.
	User string
	// GUI isolates graphical applications from each other. By default, there are no changes for them.
	GUI GUI
	// Audio makes the sound server available even if the file system is restricted.
	Audio bool
	// GVisor runs the applications on the kernel of gVisor instead of Linux.
	GVisor bool
	// DisableUserNamespaces prevents the applications from creating user namespaces. This makes it harder to exploit
	// vulnerabilities of the kernel, but breaks programs that have a sandbox of their own, such as Chromium.
	DisableUserNamespaces bool
	// AllowMountNamespaces lets the applications create mount namespaces in any case. By default, they cannot do so if this would
	// give them access to files that Paths excludes.
	AllowMountNamespaces bool
	// Workdir is the directory in which the command starts. By default, this is the home directory of the virtual user
	// or, if there is none, the current directory.
	Workdir string
	// Hostname is the name of the computer inside the sandbox. The default is "pallium".
	Hostname string
}

func readSandbox(v jsonconf.Value) (Sandbox, error) {
	var sandbox Sandbox
	setPaths := jsonconf.Set(&sandbox.Paths, readPaths)
	err := v.Object(jsonconf.Properties{
		"virtuser": jsonconf.Set(&sandbox.VirtualUser, readVirtualUser),
		"paths":    setPaths,
		"files": func(files jsonconf.Value) error { // a name for paths that the documentation used to contain
			if _, ok := v.Get("paths"); ok {
				return files.At.Errorf("cannot be combined with the property %q, which has the same meaning", "paths")
			}
			return setPaths(files)
		},
		"user":   jsonconf.Set(&sandbox.User, jsonconf.Value.NonEmptyText),
		"gui":    jsonconf.Set(&sandbox.GUI, readGUI),
		"audio":  jsonconf.Set(&sandbox.Audio, jsonconf.Value.Bool),
		"gvisor": jsonconf.Set(&sandbox.GVisor, jsonconf.Value.Bool),
		"unpriv_user_ns": func(property jsonconf.Value) error {
			possible, err := property.Bool()
			sandbox.DisableUserNamespaces, sandbox.AllowMountNamespaces = !possible, possible
			return err
		},
		"workdir":  jsonconf.Set(&sandbox.Workdir, jsonconf.Nullable(readWorkdir)),
		"hostname": jsonconf.Set(&sandbox.Hostname, jsonconf.Value.NonEmptyText),
	})
	if err != nil {
		return sandbox, err
	}
	return sandbox.complete(v.At)
}

// readWorkdir reads the initial directory of the command. An empty string stands for the current directory.
func readWorkdir(v jsonconf.Value) (string, error) {
	directory, err := v.Text()
	if err == nil && directory == "" {
		directory = "."
	}
	return directory, err
}

func (s Sandbox) complete(at jsonconf.Location) (Sandbox, error) {
	if s.Hostname == "" {
		s.Hostname = defaultHostname
	}
	var userErr, pathsErr error
	if s.VirtualUser != nil {
		s.VirtualUser, userErr = s.VirtualUser.complete(at.Property("virtuser"))
	}
	if s.Paths != nil {
		s.Paths, pathsErr = s.Paths.complete(at.Property("paths"))
	}
	return s, errors.Join(
		userErr, pathsErr, s.GUI.check(at.Property("gui")), checkHostname(at.Property("hostname"), s.Hostname))
}

// checkHostname returns an error unless Linux accepts the name and programs can read it from /etc/hostname.
func checkHostname(at jsonconf.Location, name string) error {
	invalid := func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }
	// The size of the field includes the terminating null byte.
	if maximum := len(unix.Utsname{}.Nodename) - 1; len(name) > maximum || strings.ContainsFunc(name, invalid) {
		return at.Errorf("%q is not a valid host name: it can have up to %d bytes and must not contain spaces",
			name, maximum)
	}
	return nil
}

// GUI is a way in which the applications in a sandbox can show windows.
type GUI string

const (
	// GUIUnchanged leaves the variable DISPLAY as it is.
	GUIUnchanged GUI = ""
	// GUIXpra starts a separate X server for the session with Xpra.
	GUIXpra GUI = "xpra"
	// GUIExpose gives the applications access to the X server of the user, which means that they can observe and control
	// all other windows.
	GUIExpose GUI = "expose"
)

func readGUI(v jsonconf.Value) (GUI, error) {
	switch v.Kind() {
	case jsontext.KindTrue:
		return GUIXpra, nil
	case jsontext.KindFalse:
		return GUIUnchanged, nil
	case jsontext.KindString:
		text, _ := v.Text()
		if gui := GUI(text); gui == GUIXpra || gui == GUIExpose {
			return gui, nil
		}
		return "", v.At.Errorf("must be true, false, %q or %q", GUIXpra, GUIExpose)
	default:
		return "", v.TypeError(`true, false, "xpra" or "expose"`)
	}
}

func (g GUI) check(at jsonconf.Location) error {
	if !slices.Contains([]GUI{GUIUnchanged, GUIXpra, GUIExpose}, g) {
		return at.Errorf("must be %q or %q", GUIXpra, GUIExpose)
	}
	return nil
}

// TemporaryUser is the name of the virtual user whose files are deleted at the end of the session.
const TemporaryUser = "$tmp"

// VirtualUser describes a user that exists only inside sandboxes.
type VirtualUser struct {
	// Name is the name of the user. It is required. Sessions that use the same name share their home directory, except
	// for [TemporaryUser].
	Name string
	// Skeleton is a directory with the initial content of the home directory. The default is /etc/skel.
	Skeleton string
	// NoSkeleton creates an empty home directory.
	NoSkeleton bool
}

// Temporary says whether the files of the user are deleted at the end of the session.
func (u VirtualUser) Temporary() bool { return u.Name == TemporaryUser }

// LoginName returns the name of the user inside the sandbox.
func (u VirtualUser) LoginName() string { return strings.TrimPrefix(u.Name, "$") }

func readVirtualUser(v jsonconf.Value) (*VirtualUser, error) {
	var user VirtualUser
	switch v.Kind() {
	case jsontext.KindString:
		var err error
		if user.Name, err = v.Text(); err != nil {
			return nil, err
		}
		if err := checkUserName(v.At, user.Name); err != nil {
			return nil, err
		}
	case jsontext.KindBeginObject:
		err := v.Object(jsonconf.Properties{
			"name": jsonconf.Set(&user.Name, jsonconf.Value.NonEmptyText),
			"skeleton": func(v jsonconf.Value) error {
				if v.Kind() == jsontext.KindNull || v.Kind() == jsontext.KindFalse {
					user.NoSkeleton = true
					return nil
				}
				if v.Kind() != jsontext.KindString {
					return v.TypeError("a string or false")
				}
				var err error
				user.Skeleton, err = v.Text()
				user.NoSkeleton = user.Skeleton == ""
				return err
			},
		})
		if err != nil {
			return nil, err
		}
	default:
		return nil, v.TypeError("a string or an object")
	}
	return user.complete(v.At)
}

func (u VirtualUser) complete(at jsonconf.Location) (*VirtualUser, error) {
	if u.NoSkeleton {
		u.Skeleton = ""
	} else if u.Skeleton == "" {
		u.Skeleton = DefaultSkeleton
	}
	if u.Name == "" {
		return nil, at.Errorf("the property %q is required", "name")
	}
	return &u, checkUserName(at.Property("name"), u.Name)
}

var validUserName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func checkUserName(at jsonconf.Location, name string) error {
	if name != TemporaryUser && !validUserName.MatchString(name) {
		return at.Errorf("%q is not a valid user name: it can have up to 32 lower-case letters, digits, underscores and "+
			"hyphens, and must start with a letter or an underscore", name)
	}
	return nil
}

// PathMode selects the file system to which the rules in [Paths] are applied.
type PathMode string

const (
	// PathModeAppend starts with a selection of system directories that most applications need, such as /usr. This is
	// the default.
	PathModeAppend PathMode = "append"
	// PathModeBase starts with an empty file system.
	PathModeBase PathMode = "base"
)

// Paths contains the rules that determine the file system of the sandbox. Everything else is not accessible.
type Paths struct {
	// Mode selects the file system to which the rules are applied.
	Mode PathMode
	// Blacklist contains files and directories that the applications cannot access. It can contain patterns, such as
	// /dev/video*.
	Blacklist []string
	// Whitelist contains files and directories that the applications can access. It can contain patterns as well.
	Whitelist []string
	// Bind contains files and directories of the host that appear at a different place in the sandbox.
	Bind []BindMount
	// FSMount contains file systems that are mounted in the sandbox.
	FSMount []FSMount
}

// BindMount makes a file or directory of the host accessible at a different place in the sandbox.
type BindMount struct {
	// Target is the absolute path in the sandbox.
	Target string
	// Source is the path on the host.
	Source string
}

// FSMount mounts a file system.
type FSMount struct {
	// Target is the absolute path in the sandbox.
	Target string
	// Type is the type of the file system, such as tmpfs.
	Type string
}

func readPaths(v jsonconf.Value) (*Paths, error) {
	var paths Paths
	err := v.Object(jsonconf.Properties{
		"mode": jsonconf.Set(&paths.Mode, func(v jsonconf.Value) (PathMode, error) {
			text, err := v.Text()
			if err != nil {
				return "", err
			}
			return PathMode(text), PathMode(text).check(v.At)
		}),
		"blacklist": jsonconf.Set(&paths.Blacklist, jsonconf.List(jsonconf.Value.Text)),
		"whitelist": jsonconf.Set(&paths.Whitelist, jsonconf.List(jsonconf.Value.Text)),
		"bind": jsonconf.Set(&paths.Bind, jsonconf.List(func(v jsonconf.Value) (BindMount, error) {
			target, source, err := readPair(v, "[<path in the sandbox>, <path on the host>]")
			return BindMount{Target: target, Source: source}, err
		})),
		"fsmount": jsonconf.Set(&paths.FSMount, jsonconf.List(func(v jsonconf.Value) (FSMount, error) {
			target, fsType, err := readPair(v, "[<path in the sandbox>, <type of the file system>]")
			return FSMount{Target: target, Type: fsType}, err
		})),
	})
	if err != nil {
		return nil, err
	}
	return paths.complete(v.At)
}

// readPair reads an array of two strings.
func readPair(v jsonconf.Value, format string) (first, second string, err error) {
	if v.Kind() != jsontext.KindBeginArray {
		return "", "", v.TypeError("an array in the format " + format)
	}
	pair, err := jsonconf.List(jsonconf.Value.Text)(v)
	if err != nil {
		return "", "", err
	}
	if len(pair) != 2 {
		return "", "", v.At.Errorf("must have the format %s", format)
	}
	return pair[0], pair[1], nil
}

func (m PathMode) check(at jsonconf.Location) error {
	if m != PathModeAppend && m != PathModeBase {
		return at.Errorf("must be %q or %q", PathModeAppend, PathModeBase)
	}
	return nil
}

func (p Paths) complete(at jsonconf.Location) (*Paths, error) {
	if p.Mode == "" {
		p.Mode = PathModeAppend
	}
	errs := []error{p.Mode.check(at.Property("mode"))}
	for i, pattern := range p.Blacklist {
		errs = append(errs, checkSandboxPath(at.Property("blacklist").Element(i), pattern))
	}
	for i, pattern := range p.Whitelist {
		errs = append(errs, checkMountTarget(at.Property("whitelist").Element(i), pattern))
	}
	for i, mount := range p.Bind {
		at := at.Property("bind").Element(i)
		errs = append(errs, checkMountTarget(at.Element(0), mount.Target))
		if mount.Source == "" {
			errs = append(errs, at.Element(1).Errorf("must not be empty"))
		}
	}
	for i, mount := range p.FSMount {
		at := at.Property("fsmount").Element(i)
		errs = append(errs, checkMountTarget(at.Element(0), mount.Target))
		if mount.Type == "" {
			errs = append(errs, at.Element(1).Errorf("must not be empty"))
		}
	}
	return &p, errors.Join(errs...)
}

// checkSandboxPath returns an error unless the path is absolute and unambiguous.
func checkSandboxPath(at jsonconf.Location, name string) error {
	if !path.IsAbs(name) {
		return at.Errorf("%q is not an absolute path", name)
	}
	for component := range strings.SplitSeq(name, "/") {
		if component == "." || component == ".." {
			return at.Errorf("%q must not contain the component %q", name, component)
		}
	}
	return nil
}

// checkMountTarget returns an error unless something can be mounted at the path.
func checkMountTarget(at jsonconf.Location, name string) error {
	if err := checkSandboxPath(at, name); err != nil {
		return err
	}
	if strings.Trim(name, "/") == "" {
		return at.Errorf("must not be the root directory")
	}
	return nil
}
