package vm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A Shard is a group of integration tests that run one after another in the same virtual machine.
type Shard struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Group is the part of the suite to which the shard belongs. The name of a group selects all of its shards, for
	// example for a job of a CI workflow.
	Group string `json:"group"`
	// Tests is a regular expression that selects the tests, as for the option -run of "go test".
	Tests string `json:"tests"`
	// User is the user that runs the tests: root or TestUser.
	User string `json:"user"`
	// System is the distribution in the virtual machine, one of Systems. There, pallium is the executable of a release, and all other
	// programs are missing that the distribution does not contain from the beginning. If it is empty, the virtual machine contains
	// everything that the tests need.
	System string `json:"system,omitempty"`
	// RebootTimer runs the tests under with-reboot-timer. This is required for tests that route all traffic.
	RebootTimer bool `json:"reboot_timer,omitempty"`
	// Internet gives the virtual machine access to the internet. The tests must not depend on it without a good reason.
	Internet bool `json:"internet,omitempty"`
	// Optional shards only run if somebody selects them or their group, because their result also depends on servers of others.
	Optional bool `json:"optional,omitempty"`
	// CPUs and Memory (in MiB) of the virtual machine. The default is 2 CPUs and 2048 MiB.
	CPUs   int `json:"cpus,omitempty"`
	Memory int `json:"memory,omitempty"`
	// TimeoutSeconds limits the run time of the tests, assuming hardware virtualization. The default is 600.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`

	// program replaces the test binary. The tests of this package use it to simulate tests that fail in various ways.
	program []string
}

// ShardsFile is the list of all shards, relative to the root directory of the module.
const ShardsFile = "test/integration/shards.json"

// The defaults of a shard.
const (
	defaultCPUs           = 2
	defaultMemory         = 2048
	defaultTimeoutSeconds = 600
)

// emulationFactor is how much more time the tests get without hardware virtualization. The guest is up to ten times
// slower, but the tests spend part of their time waiting.
const emulationFactor = 4

var shardName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// Validate checks the shard and fills in the defaults.
func (s *Shard) Validate() error {
	if !shardName.MatchString(s.Name) {
		return fmt.Errorf("invalid name %q", s.Name)
	}
	if s.User == "" {
		s.User = "root"
	}
	if !slices.Contains([]string{"root", TestUser}, s.User) {
		return fmt.Errorf("shard %s: the user must be root or %s", s.Name, TestUser)
	}
	if s.RebootTimer && s.User != "root" {
		return fmt.Errorf("shard %s: only root can use the reboot timer", s.Name)
	}
	if s.Tests == "" {
		return fmt.Errorf("shard %s: no tests", s.Name)
	}
	if _, err := regexp.Compile(s.Tests); err != nil {
		return fmt.Errorf("shard %s: %w", s.Name, err)
	}
	if _, ok := systems[s.System]; !ok && s.System != "" {
		return fmt.Errorf("shard %s: unknown system %q, there are %s", s.Name, s.System, strings.Join(Systems(), ", "))
	}
	if s.System != "" && s.RebootTimer {
		return fmt.Errorf("shard %s: the system %s does not contain the reboot timer", s.Name, s.System)
	}
	if s.CPUs < 0 || s.Memory < 0 || s.TimeoutSeconds < 0 {
		return fmt.Errorf("shard %s: negative number", s.Name)
	}
	if s.CPUs == 0 {
		s.CPUs = defaultCPUs
	}
	if s.Memory == 0 {
		s.Memory = defaultMemory
	}
	if s.TimeoutSeconds == 0 {
		s.TimeoutSeconds = defaultTimeoutSeconds
	}
	return nil
}

// shardTimeouts are the time limits of a shard. Each one is longer than the previous one, so that the most helpful one
// expires first.
type shardTimeouts struct {
	test    time.Duration // the test binary ends and prints the stack of each goroutine
	timer   time.Duration // the reboot timer restarts the guest
	service time.Duration // systemd stops the tests
	harness time.Duration // the harness stops waiting and collects the logs
	qemu    time.Duration // QEMU is stopped, even if the harness hangs
}

func (s *Shard) timeouts(a accelerator) shardTimeouts {
	test := time.Duration(s.TimeoutSeconds) * time.Second
	margin := time.Minute
	if a == tcg {
		test *= emulationFactor
		margin *= 2
	}
	return shardTimeouts{
		test:    test,
		timer:   test + margin,
		service: test + 2*margin,
		harness: test + 4*margin, // includes a restart of the guest
		qemu:    test + 8*margin, // includes the first start and collecting the logs
	}
}

// LoadShards reads the list of shards from a JSON file.
func LoadShards(path string) ([]Shard, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var shards []Shard
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&shards); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	names := make(map[string]bool)
	for i := range shards {
		if err := shards[i].Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if !shardName.MatchString(shards[i].Group) {
			return nil, fmt.Errorf("%s: shard %s: invalid group %q", path, shards[i].Name, shards[i].Group)
		}
		if names[shards[i].Name] {
			return nil, fmt.Errorf("%s: shard %s is defined twice", path, shards[i].Name)
		}
		names[shards[i].Name] = true
	}
	if len(shards) == 0 {
		return nil, errors.New(path + ": no shards")
	}
	for _, group := range Groups(shards) {
		if names[group] {
			return nil, fmt.Errorf("%s: %s is the name of a group and of a shard", path, group)
		}
	}
	return shards, nil
}

// Groups returns the names of the groups in the order of their first shards.
func Groups(shards []Shard) []string {
	var groups []string
	for _, s := range shards {
		if !slices.Contains(groups, s.Group) {
			groups = append(groups, s.Group)
		}
	}
	return groups
}

// SelectShards returns the shards with the given names, and those of the groups with these names, in their original order.
// If there are no names, it returns all shards that are not optional.
func SelectShards(shards []Shard, names []string) ([]Shard, error) {
	if len(names) == 0 {
		return slices.DeleteFunc(slices.Clone(shards), func(s Shard) bool { return s.Optional }), nil
	}
	has := func(s Shard, name string) bool { return s.Name == name || s.Group == name }
	for _, name := range names {
		if !slices.ContainsFunc(shards, func(s Shard) bool { return has(s, name) }) {
			return nil, fmt.Errorf("there is neither a shard nor a group with the name %q", name)
		}
	}
	return slices.DeleteFunc(slices.Clone(shards), func(s Shard) bool {
		return !slices.ContainsFunc(names, func(name string) bool { return has(s, name) })
	}), nil
}
