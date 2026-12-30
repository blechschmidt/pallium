package netns

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/blechschmidt/pallium/internal/gvisor"
	"github.com/blechschmidt/pallium/internal/ipc"
)

// Config describes a set of namespaces.
type Config struct {
	// UserNamespace says whether the set gets a user namespace, too. This is necessary if the current process is root only
	// in a user namespace itself, because programs that run as root could otherwise control all sets.
	UserNamespace bool
	// EtcDir is an existing directory for the changes to /etc. It has to be on a file system that supports overlays.
	EtcDir string
	// Files contains the new versions of files in /etc by their absolute paths. This requires EtcDir, so that the files of
	// the host do not change.
	Files map[string]File
	// RuntimeDir is the directory with the state of all sessions, which is hidden from the programs.
	RuntimeDir string
	// Hostname is the name of the computer in the namespaces. If it is empty, they have that of the host.
	Hostname string
	// Mounts are carried out in this order. If a source is in RuntimeDir, it does not exist.
	Mounts []Mount
	// Restrictions apply to all programs in the namespaces, whoever starts them.
	Restrictions Restrictions
	// GVisor makes all programs run on gVisor instead of on the kernel of the host. No program can start before StartGuest.
	GVisor *gvisor.Installation
}

// Restrictions take away possibilities from programs.
type Restrictions struct {
	// NoNewPrivileges keeps programs from getting more privileges than they have, for example through sudo.
	NoNewPrivileges bool
	// DisableKeyrings keeps programs from using the keyrings of the kernel. These do not belong to any namespace: programs can
	// read the keys of the user of the host who has the same ID, and those in the session keyring, which they inherit.
	DisableKeyrings bool
	// DisableUserNamespaces keeps programs from creating and joining namespaces. It includes NoNewPrivileges.
	DisableUserNamespaces bool
	// DisableMountNamespaces keeps programs from creating mount namespaces, but not others. It includes NoNewPrivileges.
	//
	// The kernel does not permit to rename a file if it is the place of a mount in the current namespace. In a namespace of its own, a
	// program could remove all mounts, and then move a file that a mount covers to a directory in which nothing covers it.
	DisableMountNamespaces bool
}

// File is the new version of a file. It belongs to root.
type File struct {
	Content []byte
	// Mode contains the permissions. They also apply to other users of the host, because these can have access to EtcDir. A
	// file with a secret must therefore be readable only for root.
	Mode fs.FileMode
}

// The following types are messages from the supervisor to the init process.
type (
	// controlRequest contains exactly one of its fields. If it contains none, a connection is attached to it, through
	// which a client starts a program. In this case, there is no response.
	controlRequest struct {
		Setup    *setupRequest      `json:",omitempty"`
		Files    map[string]File    `json:",omitempty"`
		Mounts   []mountInstruction `json:",omitempty"`
		Separate *separation        `json:",omitempty"`
		Read     ipc.Bytes          `json:",omitempty"` // the path of a file whose content is the answer
		// StartGuest starts gVisor.
		StartGuest bool `json:",omitempty"`
	}

	setupRequest struct {
		UserNamespace bool
		EtcDir        ipc.Bytes
		Files         map[string]File
		RuntimeDir    ipc.Bytes
		Hostname      string
		Mounts        []mountInstruction
		Restrictions  Restrictions
		GVisor        *installation
	}

	// installation is a gvisor.Installation.
	installation struct{ Runsc, Companions ipc.Bytes }

	// separation contains the arguments of Separate.
	separation struct {
		Directory ipc.Bytes
		Without   []string
	}

	// mountInstruction is a Mount in a format that does not depend on the encoding of paths.
	mountInstruction struct {
		Source, Target ipc.Bytes
		Type           string               `json:",omitempty"`
		Flags          uintptr              `json:",omitempty"`
		Options        map[string]ipc.Bytes `json:",omitempty"`
		SkipMissing    bool                 `json:",omitempty"`
		Original       bool                 `json:",omitempty"`
		Exact          bool                 `json:",omitempty"`
		ReadOnly       bool                 `json:",omitempty"`
		Link           bool                 `json:",omitempty"`
		Deny           bool                 `json:",omitempty"`
	}
)

// controlResponse is the answer of the init process.
type controlResponse struct {
	Error   *ipc.Error `json:",omitempty"`
	Content []byte     `json:",omitempty"`
}

func newSetupRequest(c Config) *setupRequest {
	request := &setupRequest{
		UserNamespace: c.UserNamespace, EtcDir: ipc.Bytes(c.EtcDir), Files: c.Files, RuntimeDir: ipc.Bytes(c.RuntimeDir),
		Hostname: c.Hostname, Mounts: encodeMounts(c.Mounts), Restrictions: c.Restrictions,
	}
	if c.GVisor != nil {
		request.GVisor = &installation{ipc.Bytes(c.GVisor.Runsc), ipc.Bytes(c.GVisor.Companions)}
	}
	return request
}

func decodeInstallation(i *installation) *gvisor.Installation {
	if i == nil {
		return nil
	}
	return &gvisor.Installation{Runsc: string(i.Runsc), Companions: string(i.Companions)}
}

func encodeMounts(mounts []Mount) []mountInstruction {
	result := make([]mountInstruction, len(mounts))
	for i, m := range mounts {
		result[i] = mountInstruction{
			Source: ipc.Bytes(m.Source), Target: ipc.Bytes(m.Target), Type: m.Type, Flags: m.Flags,
			Options: convertValues[ipc.Bytes](m.Options), SkipMissing: m.SkipMissing, Original: m.Original, Exact: m.Exact, ReadOnly: m.ReadOnly,
			Link: m.Link, Deny: m.Deny,
		}
	}
	return result
}

func decodeMounts(instructions []mountInstruction) []Mount {
	result := make([]Mount, len(instructions))
	for i, m := range instructions {
		result[i] = Mount{
			Source: string(m.Source), Target: string(m.Target), Type: m.Type, Flags: m.Flags,
			Options: convertValues[string](m.Options), SkipMissing: m.SkipMissing, Original: m.Original, Exact: m.Exact, ReadOnly: m.ReadOnly,
			Link: m.Link, Deny: m.Deny,
		}
	}
	return result
}

func convertValues[To, From ~string](from map[string]From) map[string]To {
	to := make(map[string]To, len(from))
	for name, value := range from {
		to[name] = To(value)
	}
	return to
}

// validateFiles makes sure that all files are covered by the overlay. Others could belong to the host.
func validateFiles(files map[string]File) error {
	for path := range files {
		if path != filepath.Clean(path) || !strings.HasPrefix(path, etcDirectory+"/") {
			return fmt.Errorf("cannot replace %s, because it is not in %s", path, etcDirectory)
		}
	}
	return nil
}
