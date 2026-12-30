package gui

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/sandbox"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

// Program is the name of the program that provides nested X servers.
const Program = "xpra"

const (
	// attachedMessage is a part of what the client writes as soon as it shows windows.
	attachedMessage = "Attached to "

	// The server finds its files at these paths.
	serverDirectory = "/run/xpra"
	serverPixels    = "/run/pixels"
	// The client finds the directory of the session here. In contrast to the usual path, this one is never too long for a socket.
	clientDirectory = "/proc/self/fd/3"

	socketName   = "socket"
	pixelsName   = "pixels"
	ignoredName  = "apport-ignore.xml" // see ignoreErrors
	clientSocket = clientDirectory + "/server/" + socketName

	// The server writes the content of the windows to a file that the client can read. Xpra requires that it has at least the first
	// size. The second one is sufficient for several images of a large screen. The file is on a file system in the memory.
	minPixels = 64 << 20
	maxPixels = 256 << 20
)

// files contains the paths of the files of a nested server on the host, and who uses them.
type files struct {
	server sandbox.Account
	// private is the directory of the server, client that of the client, and sockets the one in which the X server creates its socket.
	// Everybody can create files in the last one. For this reason, it is in a directory to which only the current user has access.
	private, client, sockets string
	// etc is for the namespaces of the server.
	etc string
	// pixels is a file for the content of the windows. If it is empty, the server uses the socket for it.
	pixels string
}

// createFiles creates everything that both parts of Xpra need. The cookie is the one for the nested server.
func (n *nested) createFiles(cookie []byte) (files, error) {
	path := func(name string) string { return filepath.Join(n.directory, name) }
	f := files{
		server: n.serverAccount(), private: path("server"), client: path("client"), sockets: path("sockets/x"), etc: path("etc"),
	}
	for _, directory := range []struct {
		path string
		mode os.FileMode
	}{{f.private, 0o700}, {f.client, 0o700}, {filepath.Dir(f.sockets), 0o700}, {f.sockets, os.ModeSticky | 0o777}, {f.etc, 0o755}} {
		if err := makeDirectory(directory.path, directory.mode); err != nil {
			return files{}, err
		}
	}
	if f.server.UID == n.Owner.UID {
		var err error
		if f.pixels, err = createPixels(path(pixelsName), n.Owner.User); err != nil {
			return files{}, err
		}
	}
	// Without a file, it is sufficient that the client does not offer one. The server of Xpra 6.5 cannot work with "no".
	serverShared, clientShared := option{"mmap", "yes"}, option{"mmap", "no"}
	if f.pixels != "" {
		serverShared.value, clientShared.value = serverPixels, clientDirectory+"/"+pixelsName
	}
	settings, err := n.userConfiguration()
	if err != nil {
		return files{}, fmt.Errorf("cannot read the configuration of Xpra: %w", err)
	}
	for _, part := range []struct {
		directory string
		owner     *netns.User
		options   []option
		cookie    []byte
	}{
		{f.private, f.server.User, slices.Concat(commonOptions, serverOptions, []option{serverShared}), cookie},
		{f.client, n.Owner.User, slices.Concat(commonOptions, clientOptions, []option{clientShared}), n.cookie},
	} {
		if err := writeConfiguration(part.directory, settings, part.options); err != nil {
			return files{}, err
		}
		if len(part.cookie) > 0 {
			if err := writeFile(filepath.Join(part.directory, authorityName), universalAuthority(part.cookie), nil); err != nil {
				return files{}, err
			}
		}
		if part.directory == f.client {
			if err := ignoreErrors(filepath.Join(part.directory, ignoredName), n.path); err != nil {
				return files{}, err
			}
		}
		if err := handOver(part.directory, part.owner); err != nil {
			return files{}, err
		}
	}
	return f, nil
}

// ignoreErrors writes a file for apport, which is a part of Ubuntu and reports errors in Python programs. For this purpose, it
// examines all packages that the program needs. If this is the client of Xpra, no window changes for many seconds, although most of the
// errors do not matter otherwise. With the file, apport ignores them.
func ignoreErrors(path, program string) error {
	program, err := filepath.EvalSymlinks(program)
	if err != nil {
		return err
	}
	type ignored struct {
		Program string `xml:"program,attr"`
		// Changed says until which date of change this applies to the program, because a user may be interested in later versions.
		Changed int64 `xml:"mtime,attr"`
	}
	content, err := xml.Marshal(struct {
		XMLName xml.Name `xml:"apport"`
		Ignored ignored  `xml:"ignore"`
	}{Ignored: ignored{program, math.MaxInt64}})
	if err != nil {
		return err
	}
	return writeFile(path, content, nil)
}

// handOver gives a directory to a user, with everything in it. Until then, only the current user has access to the directory. If it
// already belonged to the other user while root creates files in it, this user could make root change files somewhere else.
func handOver(directory string, user *netns.User) error {
	var paths []string
	err := filepath.WalkDir(directory, func(path string, _ fs.DirEntry, err error) error {
		paths = append(paths, path)
		return err
	})
	if err != nil {
		return err
	}
	for _, path := range slices.Backward(paths) { // The directory itself is the last one.
		if err := own(path, user); err != nil {
			return err
		}
	}
	return nil
}

// serverMounts returns the mounts for the namespaces of the server.
func (f files) serverMounts() []netns.Mount {
	mounts := []netns.Mount{
		{Source: f.private, Target: serverDirectory, Original: true},
		{Source: f.sockets, Target: socketDirectory, Original: true},
	}
	if f.pixels != "" { // The server cannot replace the file by a link to another one of the user.
		mounts = append(mounts, netns.Mount{Source: f.pixels, Target: serverPixels, Original: true})
	}
	return mounts
}

// createPixels creates the file for the content of the windows. If there is not enough memory for it, the result is empty.
func createPixels(path string, owner *netns.User) (string, error) {
	var system unix.Statfs_t
	if err := unix.Statfs(filepath.Dir(path), &system); err != nil {
		return "", &os.PathError{Op: "statfs", Path: path, Err: err}
	}
	size := sizeOfPixels(system.Bavail * uint64(system.Bsize))
	if size == 0 {
		return "", nil
	}
	return path, errors.Join(writeFile(path, nil, owner), os.Truncate(path, size))
}

// sizeOfPixels returns the size of the file for the content of the windows, or zero if there is not enough memory for it. If the file
// system were full, access to the file would end the server, so half of the available memory remains.
func sizeOfPixels(available uint64) int64 {
	size := min(maxPixels, available/2)
	if size < minPixels {
		return 0
	}
	return int64(size)
}

// xpraVariables returns the variables that both parts of Xpra need.
func xpraVariables(directory string) []string {
	return []string{
		"XPRA_USER_CONF_DIRS=" + directory,
		// These two formats make the client of version 3 lose the titles of windows, among other things. Newer versions ignore the
		// variables.
		"XPRA_USE_RENCODER=0", "XPRA_USE_RENCODEPLUS=0",
		// The versions 5 to 7 do not show a window if one of the areas that its program calls opaque begins outside of it. This is
		// the case for windows of Firefox at first. The areas only matter for the performance.
		"XPRA_OPAQUE_REGION=0",
	}
}

// serverEnvironment returns the environment of the server. It does not contain anything that programs should not get to know.
func serverEnvironment(account sandbox.Account) []string {
	var env []string
	for _, entry := range os.Environ() {
		switch name, _, _ := strings.Cut(entry, "="); {
		case name == "PATH", name == "LD_LIBRARY_PATH", name == "TZ", name == "LANG", name == "LANGUAGE", strings.HasPrefix(name, "LC_"):
			env = append(env, entry)
		}
	}
	env = append(account.Environment(env), xpraVariables(serverDirectory)...)
	return append(env, "XAUTHORITY="+serverDirectory+"/"+authorityName)
}

// clientEnvironment returns the environment of the client, which is that of the user. It has to use the display that pallium has
// checked.
func (n *nested) clientEnvironment(f files) []string {
	access := Access{Display: n.outer.String(), OnlyX11: true}
	if len(n.cookie) > 0 {
		access.Authority = filepath.Join(f.client, authorityName)
	}
	return sysutil.SetVariables(access.Environment(n.Owner.Environment(os.Environ())), append(xpraVariables(f.client),
		"GDK_BACKEND=x11",
		// Version 3 adds its logo to the icon of each window. This fails with the current version of Pillow, for example on Ubuntu 24.04, so
		// that the windows have no icon at all.
		"XPRA_ICON_OVERLAY=0",
		"APPORT_IGNORE_FILE="+filepath.Join(f.client, ignoredName),
	)...)
}
