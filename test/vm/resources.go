package vm

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	mib = 1 << 20
	gib = 1 << 30
)

// A reservation is the share of the system that a virtual machine can use at most.
type reservation struct {
	CPUs   int   `json:"cpus"`
	Memory int64 `json:"memory"` // in bytes, including QEMU itself
	// PID is the process ID of QEMU, or 0 as long as it is not running.
	PID int `json:"pid"`
}

// capacity describes the resources of the system and how much of them is in use.
type capacity struct {
	cpus       int     // CPUs that this process can use
	busyCPUs   float64 // CPUs that are in use right now, by any process
	memory     int64   // total memory in bytes
	freeMemory int64   // memory that can be used without swapping, in bytes
}

// reservedMemory returns the memory that always stays free. If the system runs out of memory, the kernel kills a
// process. This must not happen, because it can take down more than the virtual machine: if the harness runs in a systemd
// service, OOMPolicy=stop ends all other processes of the service, too.
func (c capacity) reservedMemory() int64 { return max(gib, c.memory/10) }

// reservedCPUs returns the number of CPUs that are left to other processes.
func (c capacity) reservedCPUs() int { return c.cpus / 8 }

// refuse returns the reason why the system cannot run another virtual machine at the moment, or "". running are the
// reservations of the machines that run already, and resident is the memory in bytes that each of them has in use.
func (c capacity) refuse(r reservation, running []reservation, resident []int64) string {
	freeMemory := c.freeMemory - c.reservedMemory()
	runningCPUs := 0
	for i, other := range running {
		// The machine will still claim the rest of its memory.
		freeMemory -= max(0, other.Memory-resident[i])
		runningCPUs += other.CPUs
	}
	if freeMemory < r.Memory {
		return fmt.Sprintf("it needs %s of memory, but only %s can be used", formatSize(r.Memory), formatSize(max(0, freeMemory)))
	}
	// Too few CPUs only make a machine slower. That is why the first one always starts.
	freeCPUs := float64(c.cpus-c.reservedCPUs()) - max(c.busyCPUs, float64(runningCPUs))
	if len(running) > 0 && freeCPUs < float64(r.CPUs) {
		return fmt.Sprintf("it needs %d CPUs, but only %.1f are free", r.CPUs, max(0, freeCPUs))
	}
	return ""
}

func formatSize(bytes int64) string { return fmt.Sprintf("%.1f GiB", float64(bytes)/gib) }

// measureCapacity measures the resources of the system. This takes a moment.
func measureCapacity() (capacity, error) {
	c := capacity{cpus: runtime.GOMAXPROCS(0)} // considers the CPU affinity and the CPU limit of the control group
	var err error
	if c.memory, c.freeMemory, err = systemMemory(); err != nil {
		return c, err
	}
	if limit, free, ok := cgroupMemory(); ok {
		c.memory, c.freeMemory = min(c.memory, limit), min(c.freeMemory, free)
	}
	start, startErr := cpuTime()
	startTime := time.Now()
	time.Sleep(200 * time.Millisecond)
	end, endErr := cpuTime()
	if startErr == nil && endErr == nil {
		c.busyCPUs = (end - start).Seconds() / time.Since(startTime).Seconds()
	}
	return c, nil
}

// cgroupRoot is where the control groups are mounted (version 2).
const cgroupRoot = "/sys/fs/cgroup"

// systemMemory returns the total and the available memory of the system in bytes.
func systemMemory() (total, free int64, err error) {
	if values, err := readValues("/proc/meminfo"); err == nil && values["MemAvailable"] > 0 {
		return values["MemTotal"] * 1024, values["MemAvailable"] * 1024, nil
	}
	return estimateMemory()
}

// estimateMemory does the same as systemMemory in a hardened service, which cannot read /proc/meminfo. It uses approximately the same
// definition of available memory as the kernel.
func estimateMemory() (total, free int64, err error) {
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err != nil {
		return 0, 0, fmt.Errorf("sysinfo: %w", err)
	}
	unit := int64(info.Unit)
	free = int64(info.Freeram) * unit
	if values, err := readValues(filepath.Join(cgroupRoot, "memory.stat")); err == nil {
		free += pageCache(values)
	}
	return int64(info.Totalram) * unit, free, nil
}

// pageCache returns how much memory only contains copies of files, according to the statistics of a control group. The kernel can drop
// them at any time, so this memory is available. This also applies to the ones that were used recently (active).
func pageCache(statistics map[string]int64) int64 {
	return statistics["active_file"] + statistics["inactive_file"]
}

// cgroupMemory returns the memory limit of the control group of this process and how much of it is free. ok is false if
// there is no limit.
func cgroupMemory() (limit, free int64, ok bool) {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return 0, 0, false
	}
	var group string
	for line := range strings.Lines(string(data)) {
		if path, found := strings.CutPrefix(strings.TrimSpace(line), "0::"); found {
			group = path
		}
	}
	limit, free = math.MaxInt64, math.MaxInt64
	// The limits of all parent groups apply as well.
	for ; group != "" && group != "/" && group != "."; group = filepath.Dir(group) {
		dir := filepath.Join(cgroupRoot, group)
		groupLimit, limitErr := readNumber(filepath.Join(dir, "memory.max"))
		current, currentErr := readNumber(filepath.Join(dir, "memory.current"))
		if limitErr != nil || currentErr != nil {
			continue // "max" means that there is no limit
		}
		if values, err := readValues(filepath.Join(dir, "memory.stat")); err == nil {
			current -= pageCache(values)
		}
		limit, free, ok = min(limit, groupLimit), min(free, max(0, groupLimit-current)), true
	}
	return limit, free, ok
}

// cpuTime returns the time that all CPUs together have been busy since the system was started.
func cpuTime() (time.Duration, error) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		// A hardened service cannot read /proc/stat.
		values, err := readValues(filepath.Join(cgroupRoot, "cpu.stat"))
		return time.Duration(values["usage_usec"]) * time.Microsecond, err
	}
	line, _, _ := strings.Cut(string(data), "\n")
	return parseCPULine(line)
}

// clockTicks is the number of units per second in /proc/stat (USER_HZ). It is the same on all supported systems.
const clockTicks = 100

// parseCPULine returns the busy time from the first line of /proc/stat.
func parseCPULine(line string) (time.Duration, error) {
	fields := strings.Fields(line)
	if len(fields) < 9 || fields[0] != "cpu" {
		return 0, fmt.Errorf("invalid line in /proc/stat: %q", line)
	}
	var ticks int64
	for i, field := range fields[1:9] {
		if i == 3 || i == 4 {
			continue // idle and iowait
		}
		n, err := strconv.ParseInt(field, 10, 64)
		if err != nil {
			return 0, err
		}
		ticks += n
	}
	return time.Duration(ticks) * time.Second / clockTicks, nil
}

// residentMemory returns the memory that a process has in use, in bytes, or 0 if the process does not exist.
func residentMemory(pid int) int64 {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid))
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0
	}
	pages, _ := strconv.ParseInt(fields[1], 10, 64)
	return pages * int64(os.Getpagesize())
}

// readValues reads a file with a name and a number in each line, such as /proc/meminfo.
func readValues(path string) (map[string]int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	values := make(map[string]int64)
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if n, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
			values[strings.TrimSuffix(fields[0], ":")] = n
		}
	}
	return values, nil
}

func readNumber(path string) (int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
}
