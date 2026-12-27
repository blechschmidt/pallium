package vm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRefuse(t *testing.T) {
	machine := reservation{CPUs: 2, Memory: 2 * gib}
	system := capacity{cpus: 8, memory: 16 * gib, freeMemory: 14 * gib}
	tests := []struct {
		name     string
		change   func(*capacity)
		running  int
		resident int64 // memory in use by each running machine
		want     string
	}{
		{name: "idle system"},
		{name: "one CPU stays free for others", running: 2},
		{name: "all CPUs in use by machines", running: 3, want: "needs 2 CPUs, but only 1.0 are free"},
		{name: "CPUs in use by other processes", change: func(c *capacity) { c.busyCPUs = 6 }, running: 1,
			want: "needs 2 CPUs, but only 1.0 are free"},
		{name: "first machine starts on a busy system", change: func(c *capacity) { c.busyCPUs = 8 }},
		{name: "first machine starts on a small system", change: func(c *capacity) { c.cpus = 1 }},
		{name: "small system uses all CPUs", change: func(c *capacity) { c.cpus = 4 }, running: 1},
		{name: "memory is reserved for the system", change: func(c *capacity) { c.freeMemory = 3 * gib },
			want: "needs 2.0 GiB of memory, but only 1.4 GiB can be used"},
		{name: "machine has not used its memory yet", change: func(c *capacity) { c.freeMemory = 5 * gib }, running: 1,
			want: "needs 2.0 GiB of memory, but only 1.4 GiB can be used"},
		{name: "machine has used its memory", change: func(c *capacity) { c.freeMemory = 5 * gib }, running: 1,
			resident: 2 * gib},
		{name: "machine uses more than expected", change: func(c *capacity) { c.freeMemory = 5 * gib }, running: 1,
			resident: 3 * gib},
		{name: "no memory at all", change: func(c *capacity) { c.freeMemory = 0 }, want: "only 0.0 GiB can be used"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := system
			if test.change != nil {
				test.change(&c)
			}
			var running []reservation
			var resident []int64
			for range test.running {
				running, resident = append(running, machine), append(resident, test.resident)
			}
			got := c.refuse(machine, running, resident)
			if (got == "") != (test.want == "") || !strings.Contains(got, test.want) {
				t.Errorf("refuse() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestMeasureCapacity(t *testing.T) {
	c, err := measureCapacity()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%+v", c)
	if c.cpus < 1 || c.memory < 64*mib || c.freeMemory <= 0 || c.freeMemory > c.memory || c.busyCPUs < 0 {
		t.Errorf("implausible capacity: %+v", c)
	}
}

// TestEstimateMemory compares the estimate with what the kernel says.
func TestEstimateMemory(t *testing.T) {
	values, err := readValues("/proc/meminfo")
	if err != nil {
		t.Skip(err)
	}
	if _, err := os.Stat(filepath.Join(cgroupRoot, "memory.current")); err == nil {
		t.Skip("the statistics are those of a container, not of the system")
	}
	total, free, err := estimateMemory()
	if err != nil {
		t.Fatal(err)
	}
	// The kernel also counts memory of its own that it can release, and subtracts a reserve, which is small compared with
	// reservedMemory.
	available, tolerance := values["MemAvailable"]*1024, 256*mib+total/50
	if total != values["MemTotal"]*1024 || free > available+tolerance || free < available-values["SReclaimable"]*1024-tolerance {
		t.Errorf("got %d of %d bytes, want values similar to %v", free, total, values)
	}
}

func TestParseCPULine(t *testing.T) {
	got, err := parseCPULine("cpu  100 20 30 5000 400 5 45 0 7 8")
	if err != nil || got != 2*time.Second {
		t.Errorf("parseCPULine() = %v, %v, want 2s", got, err)
	}
	for _, line := range []string{"", "cpu 1 2 3", "cpu0 1 2 3 4 5 6 7 8", "cpu a b c d e f g h"} {
		if got, err := parseCPULine(line); err == nil {
			t.Errorf("parseCPULine(%q) = %v, want an error", line, got)
		}
	}
}
