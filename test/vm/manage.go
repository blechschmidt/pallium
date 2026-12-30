package vm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/pallium/dist"
)

// shellTimeout limits how long a virtual machine for interactive use can run.
const shellTimeout = 8 * time.Hour

// ShellOptions configure Shell.
type ShellOptions struct {
	Repository string // the root directory of the module
	User       string // root or TestUser
	System     string // as in a Shard
	Release    string // as in RunOptions
	Internet   bool   // whether the virtual machine has access to the internet
}

// Shell starts a virtual machine that contains the programs, and opens an interactive shell in it.
func (h *Harness) Shell(ctx context.Context, options ShellOptions) error {
	shard := Shard{Name: "shell", Tests: ".", User: options.User, System: options.System}
	if err := shard.Validate(); err != nil {
		return err
	}
	sshProgram, err := exec.LookPath("ssh")
	if err != nil {
		return err
	}
	accelerator, err := chooseAccelerator()
	if accelerator == "" {
		return err
	}
	tmp, err := h.temporaryDir("shell")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	e, err := h.newEnvironment(ctx, shard.System, RunOptions{Repository: options.Repository, Release: options.Release}, tmp)
	if err != nil {
		return err
	}
	m, err := h.startTestMachine(ctx, e.image, accelerator, machineOptions{
		name: shard.Name, cpus: shard.CPUs, memory: shard.Memory, internet: options.Internet, logDir: tmp, timeout: shellTimeout,
	})
	if err != nil {
		return err
	}
	defer m.close()
	if _, err := m.waitForGuest(ctx, ""); err != nil {
		return err
	}
	if err := errors.Join(m.finishBoot(ctx), m.installPayload(ctx, e.payload)); err != nil {
		return err
	}
	// The host key is known, so ssh does not have to ask.
	hostKey, err := os.ReadFile(filepath.Join(e.image.dir, hostKeyFile))
	if err != nil {
		return err
	}
	knownHosts := filepath.Join(tmp, "known_hosts")
	if err := os.WriteFile(knownHosts, []byte("pallium-test-vm "+string(hostKey)+"\n"), 0o600); err != nil {
		return err
	}
	m.logf("The programs are in %s/bin. The virtual machine is deleted when the shell ends.", payloadDir)
	cmd := exec.Command(sshProgram, "-F", "none", "-t",
		"-i", filepath.Join(e.image.dir, clientKeyFile), "-o", "IdentitiesOnly=yes",
		"-o", "UserKnownHostsFile="+knownHosts, "-o", "HostKeyAlias=pallium-test-vm", "-o", "StrictHostKeyChecking=yes",
		"-p", strconv.Itoa(m.port), shard.User+"@127.0.0.1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	var exit *exec.ExitError
	if err := cmd.Run(); err != nil && !errors.As(err, &exit) { // the status is that of the last command in the shell
		return err
	}
	return nil
}

// Info describes the system and how it would be used.
func (h *Harness) Info(ctx context.Context, w io.Writer) error {
	accelerator, reason := chooseAccelerator()
	if accelerator == "" {
		return reason
	}
	acceleration := string(accelerator)
	if reason != nil {
		acceleration += fmt.Sprintf(" (no hardware virtualization: %v)", reason)
	}
	q, err := h.findQEMU(ctx)
	if err != nil {
		return err
	}
	version, err := q.version(ctx)
	if err != nil {
		return err
	}
	c, err := measureCapacity()
	if err != nil {
		return err
	}
	running, err := runningMachines(h.path("machines"))
	if err != nil {
		return err
	}
	resident := make([]int64, len(running))
	for i, r := range running {
		resident[i] = residentMemory(r.PID)
	}
	// Count how many machines could be started now.
	machine := newReservation(accelerator, defaultCPUs, defaultMemory)
	possible := 0
	for all := slices.Clone(running); c.refuse(machine, all, append(slices.Clone(resident), make([]int64, possible)...)) == ""; possible++ {
		all = append(all, machine)
	}
	image := ImageKey()
	if _, err := loadImage(h.path("images", image)); err != nil {
		image += " (does not exist yet)"
	}
	_, err = fmt.Fprintf(w, `QEMU:          %s (%s)
Accelerator:   %s
CPUs:          %d, %.1f in use
Memory:        %s, %s available
Machines:      %d running, %d more can be started now
Image:         %s
Cache:         %s
`, version, q.system, acceleration, c.cpus, c.busyCPUs, formatSize(c.memory), formatSize(c.freeMemory), len(running),
		possible, image, h.cacheDir)
	return err
}

// Clean deletes the images and downloads of other versions of this package, and what remains of killed processes.
func (h *Harness) Clean(ctx context.Context) error {
	// Stopped machines are deleted before a new one starts, too.
	if _, err := runningMachines(h.path("machines")); err != nil {
		return err
	}
	entries, err := os.ReadDir(h.cacheDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), temporaryPrefix) {
			continue
		}
		// No process uses its directory for longer than a shell can stay open.
		if info, err := entry.Info(); err != nil || time.Since(info.ModTime()) < 2*shellTimeout {
			continue
		}
		h.logf("Deleting %s", h.path(entry.Name()))
		if err := os.RemoveAll(h.path(entry.Name())); err != nil {
			return err
		}
	}
	keep := map[string]bool{ImageKey(): true}
	for _, d := range slices.Concat([]download{baseImage}, toolDownloads(), dist.HelperDownloads("amd64")) {
		keep[d.Name()] = true
	}
	for _, s := range systems {
		if s.checksumURL == "" { // Otherwise, it is unknown whether the image is still the current one.
			keep[s.Name()] = true
		}
	}
	for _, dir := range []string{"images", "downloads"} {
		entries, err := os.ReadDir(h.path(dir))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, entry := range entries {
			// Lock files are kept, because another process may be waiting for the lock.
			if keep[entry.Name()] || strings.HasSuffix(entry.Name(), ".lock") {
				continue
			}
			target := h.path(dir, entry.Name())
			// Files that are being created right now belong to the process that holds the lock.
			name, _, _ := strings.Cut(strings.TrimSuffix(entry.Name(), ".partial"), ".tmp-")
			lock, err := tryLock(h.path(dir, name+".lock"))
			if err != nil {
				return err
			}
			if lock == nil {
				h.logf("Keeping %s, which is in use", target)
				continue
			}
			h.logf("Deleting %s", target)
			if err := errors.Join(os.RemoveAll(target), lock.Close()); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}
