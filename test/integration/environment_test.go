package integration

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// allNamespaces are the namespaces that pallium uses, except for the user namespace.
const allNamespaces = syscall.CLONE_NEWNET | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWUTS |
	syscall.CLONE_NEWIPC

// TestEnvironment checks that the virtual machine offers what the other tests need. It runs as root and as an
// unprivileged user.
func TestEnvironment(t *testing.T) {
	root := os.Getuid() == 0
	t.Logf("Running as user %d", os.Getuid())

	t.Run("namespaces", func(t *testing.T) {
		flags := uintptr(allNamespaces)
		if !root {
			// Without a user namespace, this must fail. Otherwise, the test would not show that user namespaces work.
			if out, err := inNamespaces(t, "namespaces", flags); !errors.Is(err, os.ErrPermission) {
				t.Errorf("namespaces without a user namespace: %v (want permission denied)\n%s", err, out)
			}
			flags |= syscall.CLONE_NEWUSER
		}
		out, err := inNamespaces(t, "namespaces", flags)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		t.Log(out)
	})

	// Root can use user namespaces as well.
	t.Run("user namespace", func(t *testing.T) {
		out, err := inNamespaces(t, "namespaces", allNamespaces|syscall.CLONE_NEWUSER)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		t.Log(out)
	})

	t.Run("tun device", func(t *testing.T) {
		err := createTUN("pmtest0")
		if root && err != nil {
			t.Error(err)
		}
		if !root && !errors.Is(err, os.ErrPermission) {
			t.Errorf("create a TUN device without root privileges: %v (want permission denied)", err)
		}
	})

	t.Run("programs", testPrograms)
}

// checkNamespaces runs as root in new namespaces. It uses each of them in a way that would fail otherwise.
func checkNamespaces() error {
	if pid := os.Getpid(); pid != 1 {
		return fmt.Errorf("process ID = %d in the PID namespace, want 1", pid)
	}

	// Network namespace
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	if len(interfaces) != 1 || interfaces[0].Name != "lo" {
		return fmt.Errorf("network interfaces = %v, want only lo", interfaces)
	}
	if err := createTUN("pmtest0"); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"ip", "link", "add", "pmtest1", "type", "veth", "peer", "name", "pmtest2"},
		{"ip", "link", "add", "pmtest3", "type", "bridge"},
		{"nft", "add table inet pmtest; add chain inet pmtest nat { type nat hook postrouting priority 100; }; " +
			"add rule inet pmtest nat masquerade"},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, out)
		}
	}

	// Mount namespace
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	if err := unix.Mount("tmpfs", "/mnt", "tmpfs", 0, ""); err != nil {
		return fmt.Errorf("mount tmpfs: %w", err)
	}
	for _, dir := range []string{"/mnt/upper", "/mnt/work", "/mnt/etc"} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			return err
		}
	}
	options := "lowerdir=/etc,upperdir=/mnt/upper,workdir=/mnt/work"
	if err := unix.Mount("overlay", "/mnt/etc", "overlay", 0, options); err != nil {
		return fmt.Errorf("mount overlay: %w", err)
	}
	if err := unix.Mount("proc", "/proc", "proc", 0, ""); err != nil {
		return fmt.Errorf("mount proc: %w", err)
	}

	// UTS namespace
	if err := unix.Sethostname([]byte("pmtest")); err != nil {
		return fmt.Errorf("set the host name: %w", err)
	}

	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return err
	}
	fmt.Printf("All namespaces work, including a TUN device in the network namespace. User mapping: %s\n",
		strings.Join(strings.Fields(string(uidMap)), " "))
	return nil
}

// createTUN creates a TUN device, checks that it exists, and removes it.
func createTUN(name string) error {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open /dev/net/tun: %w", err)
	}
	defer unix.Close(fd) // removes the device
	request, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
		return fmt.Errorf("create a TUN device: %w", err)
	}
	if _, err := net.InterfaceByName(name); err != nil {
		return err
	}
	return nil
}

// testPrograms checks that the external programs can be started, so that a broken installation does not look like an
// error of pallium.
func testPrograms(t *testing.T) {
	commands := []string{
		"curl --version",
		"danted -v",
		"dhclient --version",
		"dig -v",
		"dnsmasq --version",
		"nft --version",
		"ocserv --version",
		"openconnect --version",
		"openssl version",
		"openvpn --version",
		"pulseaudio --version",
		"runsc --version",
		"slirp4netns --version",
		"slirpnetstack --version",
		"socat -V",
		"squid --version",
		"ssh -V",
		"tcpdump --version",
		"tor --version",
		"tshark --version",
		"tun2socks --version",
		"wg --version",
		"xpra --version",
		"Xvfb -help",
	}
	if os.Getuid() == 0 {
		// Only root and the members of the group dip may execute these programs.
		commands = append(commands, "pppd --version", "pppoe -V")
	}
	for _, command := range commands {
		args := strings.Fields(command)
		t.Run(args[0], func(t *testing.T) {
			t.Parallel()
			path, err := exec.LookPath(args[0])
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			out, err := exec.CommandContext(ctx, path, args[1:]...).CombinedOutput()
			if err != nil {
				t.Errorf("%s: %v\n%s", command, err, out)
			}
			line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
			t.Logf("%s: %s", filepath.Base(path), line)
		})
	}
}
