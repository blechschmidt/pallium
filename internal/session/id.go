// Package session builds the chain of a profile, keeps track of running sessions and tears them down.
package session

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	// idPrefix marks the names that belong to pallium.
	idPrefix = "pm"

	profilePrefix = "profile_"
	sessionPrefix = "session_"
)

// ID is a unique identifier of a profile or a session. It is a hash of the location, so that all processes derive the
// same names from it.
type ID [sha256.Size]byte

// NewID returns the ID for a location, which is a URL like file:///etc/pallium/profiles/tor.json.
func NewID(location string) ID {
	return sha256.Sum256([]byte(location))
}

// String returns the ID in a format that is suitable for file names.
func (id ID) String() string {
	return idPrefix + base64.RawURLEncoding.EncodeToString(id[:])
}

// ProfileDir is the directory that contains the state of all running sessions of a profile.
type ProfileDir string

// NewProfileDir returns the directory for the profile at the given location. It does not create the directory.
func NewProfileDir(runtimeDir, location string) ProfileDir {
	return ProfileDir(filepath.Join(runtimeDir, profilePrefix+NewID(location).String()))
}

// profileDirs returns the directories of all profiles that have sessions. The sessions do not have to be running.
func profileDirs(runtimeDir string) ([]ProfileDir, error) {
	entries, err := os.ReadDir(runtimeDir)
	if err != nil {
		return nil, fmt.Errorf("cannot list the sessions: %w", err)
	}
	var profiles []ProfileDir
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), profilePrefix) {
			profiles = append(profiles, ProfileDir(filepath.Join(runtimeDir, entry.Name())))
		}
	}
	return profiles, nil
}

// runtimeDir returns the directory with the state of all sessions.
func (d ProfileDir) runtimeDir() string { return filepath.Dir(string(d)) }

// Session returns the directory for the state of a session. It does not create the directory.
func (d ProfileDir) Session(index int) Dir {
	return Dir(filepath.Join(string(d), sessionPrefix+strconv.Itoa(index)))
}

// indexes returns the sorted indexes of all sessions that have a directory, including those that do not run any more.
func (d ProfileDir) indexes() ([]int, error) {
	entries, err := os.ReadDir(string(d))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("cannot list the sessions: %w", err)
	}
	var indexes []int
	for _, entry := range entries {
		text, ok := strings.CutPrefix(entry.Name(), sessionPrefix)
		index, err := strconv.Atoi(text)
		if ok && err == nil && index >= 0 {
			indexes = append(indexes, index)
		}
	}
	slices.Sort(indexes)
	return indexes, nil
}

// Dir is the directory that contains the state of a running session.
type Dir string

// ID returns the ID of the session.
func (d Dir) ID() ID {
	return NewID("file://" + string(d))
}
