package bundle

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

// existing is an interpreter that every system has.
const existing = "/proc/self/exe"

// program returns a file that has the format of a program, but no code. The text makes it unique.
func program(t *testing.T, interpreter, text string) []byte {
	t.Helper()
	header := elf.Header64{
		Ident: [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)},
		Type:  uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: uint32(elf.EV_CURRENT), Phoff: 64, Ehsize: 64,
		Phentsize: 56, Phnum: 1, Shentsize: 64,
	}
	segment := elf.Prog64{Type: uint32(elf.PT_NOTE)}
	if interpreter != "" {
		segment = elf.Prog64{Type: uint32(elf.PT_INTERP), Off: 64 + 56, Filesz: uint64(len(interpreter)) + 1}
	}
	var b bytes.Buffer
	for _, part := range []any{header, segment, []byte(interpreter + "\x00" + text)} {
		if err := binary.Write(&b, binary.LittleEndian, part); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

// testFiles returns two programs, one of which has a library.
func testFiles(t *testing.T, version string) []File {
	return []File{
		{"tor/tor", program(t, existing, "tor "+version)},
		{"tor/lib/libevent.so", program(t, "", strings.Repeat("library", 1000))},
		{"tor/geoip", []byte("addresses")},
		{"runsc/runsc", program(t, "", "runsc")},
		{"runsc/gvisor-bin/gvisor_sentry", program(t, "", "sentry")},
	}
}

func testArchive(t *testing.T, files []File) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, files); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// unpack unpacks a program and returns whether this was necessary.
func unpack(t *testing.T, p *Program, cache string) (*Unpacked, bool) {
	t.Helper()
	announced := false
	u, err := p.Unpack(t.Context(), cache, func(directory string) {
		if announced = true; directory != p.Directory(cache) {
			t.Errorf("got the directory %q, want %q", directory, p.Directory(cache))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	return u, announced
}

// checkFiles checks what is in the directory of a program.
func checkFiles(t *testing.T, directory string, want map[string][]byte) {
	t.Helper()
	var got []string
	err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		name, _ := filepath.Rel(directory, path)
		if info.Mode().Perm() != 0o755 {
			t.Errorf("%s has the mode %v", name, info.Mode())
		}
		if entry.IsDir() {
			return nil
		}
		got = append(got, name)
		if content, err := os.ReadFile(path); err != nil || !bytes.Equal(content, want[name]) {
			t.Errorf("%s has the wrong content (%v)", name, err)
		}
		return nil
	})
	if err != nil || len(got) != len(want) {
		t.Errorf("got the files %q (%v), want %d", got, err, len(want))
	}
}

func names(t *testing.T, directory string) []string {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if entry.Name() != lockName {
			names = append(names, entry.Name())
		}
	}
	return names
}

func TestFind(t *testing.T) {
	if p := Find("tor"); p != nil {
		t.Error("this program has been built without a bundle, but it contains Tor")
	}
	archive := testArchive(t, append(testFiles(t, "1"), File{"foreign/foreign", program(t, "/missing/ld.so", "")}))
	for name, want := range map[string]bool{
		"tor": true, "runsc": true, "to": false, "lib": false, "": false, "slirpnetstack": false,
		"foreign": false, // The system lacks its interpreter.
	} {
		if p := find(archive, name); p != nil != want {
			t.Errorf("%q: got %v, want %v", name, p != nil, want)
		}
	}
}

func TestWrite(t *testing.T) {
	files := testFiles(t, "1")
	if first, second := testArchive(t, files), testArchive(t, files); first != second {
		t.Error("the archive is different each time")
	}
	if err := Write(new(bytes.Buffer), []File{{"tor/tor", files[0].Content[:50]}}); err == nil {
		t.Error("an incomplete program has been accepted")
	}
}

func TestUnpack(t *testing.T) {
	defer unix.Umask(unix.Umask(0o077)) // As root, another user needs access to the programs anyway.
	files, cache := testFiles(t, "1"), t.TempDir()
	archive := testArchive(t, files)
	tor := find(archive, "tor")
	want := map[string][]byte{"tor": files[0].Content, "lib/libevent.so": files[1].Content, "geoip": files[2].Content}

	first, announced := unpack(t, tor, cache)
	if !announced {
		t.Error("nobody has been told about the first use")
	}
	directory := tor.Directory(cache)
	if first.Path != directory+"/tor" {
		t.Errorf("got the path %q, want it in %q", first.Path, directory)
	}
	checkFiles(t, directory, want)
	before, err := os.Stat(first.Path)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("again", func(t *testing.T) {
		second, announced := unpack(t, tor, cache)
		if after, err := os.Stat(second.Path); err != nil || announced || !os.SameFile(before, after) {
			t.Errorf("the program has been unpacked a second time (%v)", err)
		}
	})
	t.Run("another", func(t *testing.T) {
		runsc := find(archive, "runsc")
		if u, _ := unpack(t, runsc, cache); u.Path != runsc.Directory(cache)+"/runsc" {
			t.Errorf("got the path %q", u.Path)
		}
		checkFiles(t, runsc.Directory(cache), map[string][]byte{"runsc": files[3].Content, "gvisor-bin/gvisor_sentry": files[4].Content})
		checkFiles(t, directory, want)
	})
	for name, damage := range map[string]func(path string) error{
		"deleted":   os.Remove,
		"truncated": func(path string) error { return os.Truncate(path, 10) },
		"mode":      func(path string) error { return os.Chmod(path, 0o644) },
		"directory": func(path string) error { return errors.Join(os.Remove(path), os.Mkdir(path, 0o755)) },
		"link":      func(path string) error { return errors.Join(os.Remove(path), os.Symlink(existing, path)) },
	} {
		t.Run("damaged/"+name, func(t *testing.T) {
			if err := damage(filepath.Join(directory, "lib/libevent.so")); err != nil {
				t.Fatal(err)
			}
			if _, announced := unpack(t, tor, cache); !announced {
				t.Error("the program has not been unpacked again")
			}
			checkFiles(t, directory, want)
		})
	}
}

// TestUnpackVersions checks which other versions of a program a new one deletes.
func TestUnpackVersions(t *testing.T) {
	cache := t.TempDir()
	version := func(name, version string) *Program { return find(testArchive(t, testFiles(t, version)), name) }
	runsc, unused, used, current := version("runsc", ""), version("tor", "1"), version("tor", "2"), version("tor", "3")
	base := func(p *Program) string { return filepath.Base(p.Directory(cache)) }
	expect := func(t *testing.T, want ...string) {
		t.Helper()
		slices.Sort(want)
		if got := names(t, cache); !slices.Equal(got, want) {
			t.Errorf("the cache contains %q, want %q", got, want)
		}
	}
	unpack(t, runsc, cache)
	u, _ := unpack(t, unused, cache)
	if err := u.Close(); err != nil {
		t.Fatal(err)
	}
	active, _ := unpack(t, used, cache)
	expect(t, base(runsc), base(used))

	// Something else than a former version does not belong to pallium.
	for _, name := range []string{temporaryPrefix + "1/lib", "torrent/lib"} {
		if err := os.MkdirAll(filepath.Join(cache, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	unpack(t, current, cache)
	expect(t, base(runsc), base(used), base(current), "torrent")

	if err := active.Close(); err != nil {
		t.Fatal(err)
	}
	unpack(t, current, cache)
	expect(t, base(runsc), base(used), base(current), "torrent") // Nothing had to be unpacked.
	if err := os.RemoveAll(current.Directory(cache)); err != nil {
		t.Fatal(err)
	}
	unpack(t, current, cache)
	expect(t, base(runsc), base(current), "torrent")
}

func TestUnpackParallel(t *testing.T) {
	cache, tor := t.TempDir(), find(testArchive(t, testFiles(t, "1")), "tor")
	var wg sync.WaitGroup
	var announcements atomic.Int32
	for range 8 {
		wg.Go(func() {
			u, err := tor.Unpack(t.Context(), cache, func(string) { announcements.Add(1) })
			if err != nil {
				t.Error(err)
				return
			}
			u.Close()
		})
	}
	wg.Wait()
	if count := announcements.Load(); count != 1 {
		t.Errorf("the program has been unpacked %d times", count)
	}
	if got := names(t, cache); !slices.Equal(got, []string{filepath.Base(tor.Directory(cache))}) {
		t.Errorf("the cache contains %q", got)
	}
}

func TestUnpackError(t *testing.T) {
	tor := find(testArchive(t, testFiles(t, "1")), "tor")
	expect := func(t *testing.T, cache, want string) {
		t.Helper()
		if _, err := tor.Unpack(t.Context(), cache, func(string) {}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got the error %v, want one that contains %q", err, want)
		}
	}
	t.Run("noexec", func(t *testing.T) {
		var system unix.Statfs_t
		if err := unix.Statfs("/proc", &system); err != nil || system.Flags&unix.ST_NOEXEC == 0 {
			t.Skipf("programs can run in /proc on this system (%v)", err)
		}
		expect(t, "/proc", "programs cannot run in /proc, because its file system has the mount option noexec")
	})
	t.Run("missing", func(t *testing.T) {
		expect(t, filepath.Join(t.TempDir(), "missing"), "cannot use the program \"tor\" that is part of pallium: statfs ")
	})
	t.Run("damaged", func(t *testing.T) {
		archive := []byte(testArchive(t, testFiles(t, "1")))
		archive[bytes.Index(archive, []byte("tor/tor"))+len("tor/tor")+20] ^= 0xff
		tor, cache := find(string(archive), "tor"), t.TempDir()
		if _, err := tor.Unpack(t.Context(), cache, func(string) {}); err == nil {
			t.Error("there is no error")
		}
		if got := names(t, cache); got != nil {
			t.Errorf("the cache contains %q", got)
		}
	})
}
