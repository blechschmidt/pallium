package sysutil

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// sysctlDirectory contains the kernel parameters.
var sysctlDirectory = "/proc/sys"

// ReadSysctl returns the value of a kernel parameter. The name contains slashes, as in net/ipv4/ip_forward, because the
// names of network interfaces can contain dots.
//
// The parameters below net belong to the network namespace of the calling thread.
func ReadSysctl(name string) (string, error) {
	value, err := os.ReadFile(filepath.Join(sysctlDirectory, name))
	if err != nil {
		return "", fmt.Errorf("cannot read the kernel parameter %s: %w", dotted(name), err)
	}
	return strings.TrimSpace(string(value)), nil
}

// ReadSysctls returns the values of all kernel parameters whose names match a pattern of [filepath.Match], such as
// net/ipv4/conf/*/forwarding.
func ReadSysctls(pattern string) (map[string]string, error) {
	paths, err := filepath.Glob(filepath.Join(sysctlDirectory, pattern))
	if err != nil {
		return nil, err
	}
	values := make(map[string]string, len(paths))
	for _, path := range paths {
		name := strings.TrimPrefix(path, sysctlDirectory+"/")
		value, err := ReadSysctl(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue // The network interface has just disappeared.
		}
		if err != nil {
			return nil, err
		}
		values[name] = value
	}
	return values, nil
}

// WriteSysctl changes a kernel parameter. The name has the same format as that for ReadSysctl.
func WriteSysctl(name, value string) error {
	// Without O_CREATE and O_TRUNC, unlike os.WriteFile, because the files are not ordinary ones.
	file, err := os.OpenFile(filepath.Join(sysctlDirectory, name), os.O_WRONLY, 0)
	if err == nil {
		_, err = file.WriteString(value)
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		return fmt.Errorf("cannot set the kernel parameter %s to %q: %w", dotted(name), value, err)
	}
	return nil
}

// dotted converts the name of a kernel parameter to the format that sysctl prints: a slash becomes a dot and vice versa.
func dotted(name string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '/':
			return '.'
		case '.':
			return '/'
		default:
			return r
		}
	}, name)
}
