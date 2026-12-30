package config

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/blechschmidt/pallium/internal/jsonconf"
)

// Profile is a valid configuration together with its origin. It has no connection to running sessions.
type Profile struct {
	// Config is the configuration. All optional fields have their defaults.
	Config Config

	path     string
	location string
}

// Load reads a profile from a file. The extensions .yml and .yaml stand for YAML and .json for JSON. The format of any other file is
// that of its content, see [Parse]. An invalid profile causes an [*InvalidError].
func Load(path string) (*Profile, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("cannot determine the current directory: %w", err)
	}
	document, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read the profile: %w", err)
	}
	config, err := decode(document, filepath.Ext(path))
	if err != nil {
		return nil, &InvalidError{Path: path, Err: err}
	}
	return &Profile{Config: config, path: path, location: FileLocation(path)}, nil
}

// FileLocation returns the location of the profile in a file, which does not have to exist any more. The path has to be
// absolute.
func FileLocation(path string) string { return "file://" + path }

// Parse reads a profile from a document. If it starts with a brace, it is in JSON format, and otherwise in YAML format. An invalid
// profile causes an [*InvalidError].
func Parse(document []byte) (*Profile, error) {
	config, err := decode(document, "")
	if err != nil {
		return nil, &InvalidError{Err: err}
	}
	return &Profile{Config: config, location: newLocation()}, nil
}

// New creates a profile from a configuration. The profile refers to the configuration, so it must not be modified
// afterwards. An invalid configuration causes an [*InvalidError].
func New(config Config) (*Profile, error) {
	config, err := config.complete("")
	if err != nil {
		return nil, &InvalidError{Err: err}
	}
	return &Profile{Config: config, location: newLocation()}, nil
}

// decode reads a configuration from a file with the given extension.
func decode(document []byte, extension string) (Config, error) {
	read := jsonconf.Decode[Config]
	if isYAML(document, extension) {
		read = jsonconf.DecodeYAML[Config]
	}
	config, err := read(document, readConfig)
	if err != nil {
		return Config{}, err
	}
	return config.complete("") // for the parts that the document does not contain
}

func isYAML(document []byte, extension string) bool {
	switch extension {
	case jsonExtension:
		return false
	case ".yml", ".yaml":
		return true
	default:
		return !bytes.HasPrefix(bytes.TrimLeft(document, " \t\r\n"), []byte("{"))
	}
}

// newLocation returns a new location for a profile that is not from a file. Its random part keeps it apart from the
// locations of former processes with the same ID.
func newLocation() string {
	return fmt.Sprintf("mem://%d/%s", os.Getpid(), rand.Text())
}

// Path returns the absolute path of the file, or an empty string if the profile is not from a file.
func (p *Profile) Path() string { return p.path }

// Location returns a text that identifies the profile. Two profiles have the same location only if they are from the
// same file.
func (p *Profile) Location() string { return p.location }

// InvalidError says why a profile is invalid.
type InvalidError struct {
	// Path is the absolute path of the file, or an empty string if the profile is not from a file.
	Path string
	// Err describes the mistakes. Its message has one line for each of them.
	Err error
}

// Error implements the error interface.
func (e *InvalidError) Error() string {
	message := "invalid profile"
	if e.Path != "" {
		message += " " + e.Path
	}
	mistakes := e.Err.Error()
	if !strings.Contains(mistakes, "\n") {
		return message + ": " + mistakes
	}
	return message + ":\n  " + strings.ReplaceAll(mistakes, "\n", "\n  ")
}

// Unwrap returns the error that describes the mistakes.
func (e *InvalidError) Unwrap() error { return e.Err }
