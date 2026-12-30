package integration

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"image/color"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	// desktopTime limits how long a test waits for a graphical program. In an emulated virtual machine, the start of a
	// browser takes about a minute, and much longer if the computer has other work to do.
	desktopTime = 8 * time.Minute

	// usePulseAudio is the configuration of a PulseAudio daemon without a sound card. Everything that programs play is
	// available at the source "out.monitor". The last two modules are part of the usual configuration.
	usePulseAudio = `
		load-module module-null-sink sink_name=out rate=44100
		load-module module-native-protocol-unix
		load-module module-augment-properties
		load-module module-filter-apply
	`
	sampleRate    = 44100
	toneFrequency = 1000

	// closeScript does the same as a window manager if the user closes a window. The argument is its ID.
	closeScript = `
import ctypes, sys
x11 = ctypes.CDLL("libX11.so.6")
x11.XOpenDisplay.restype = ctypes.c_void_p
x11.XInternAtom.restype = ctypes.c_ulong
class Message(ctypes.Structure):
    _fields_ = [("type", ctypes.c_int), ("serial", ctypes.c_ulong), ("send_event", ctypes.c_int), ("display", ctypes.c_void_p),
                ("window", ctypes.c_ulong), ("message_type", ctypes.c_ulong), ("format", ctypes.c_int), ("data", ctypes.c_long * 5)]
display, window = ctypes.c_void_p(x11.XOpenDisplay(None)), int(sys.argv[1], 0)
protocols, close = (x11.XInternAtom(display, name, 0) for name in (b"WM_PROTOCOLS", b"WM_DELETE_WINDOW"))
event = ctypes.create_string_buffer(192)
message = Message(33, 0, 1, display, window, protocols, 32, (close, 0, 0, 0, 0))
ctypes.memmove(event, ctypes.byref(message), ctypes.sizeof(message))
x11.XSendEvent(display, ctypes.c_ulong(window), 0, ctypes.c_long(0), event)
x11.XSync(display, 0)
`
)

// desktop is that of the user tester. If the tests run as root, they call pallium in the same way as sudo does it for this
// user.
type desktop struct {
	account    *user.User
	credential *syscall.Credential // nil if the tests run as the user
	// client is the computer with the desktop. If it is nil, this is the machine on which the tests run.
	client *palliumClient
	// directory contains the files of the servers. It belongs to the user.
	directory string
	// display and cookie are those of the X server, see startDisplay.
	display string
	cookie  []byte
}

func newDesktop(t *testing.T) *desktop {
	t.Helper()
	d := &desktop{account: testerAccount(t), directory: sharedDir(t)}
	if privileged() {
		d.credential = lookupTester(t)
		if err := os.Chown(d.directory, int(d.credential.Uid), int(d.credential.Gid)); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SUDO_UID", d.account.Uid)
		t.Setenv("SUDO_GID", d.account.Gid)
	}
	return d
}

// newDesktop returns the desktop of the user tester on the client of the lab, with an X server and PulseAudio. The test must not
// need other ones.
func (c palliumClient) newDesktop(t *testing.T) *desktop {
	t.Helper()
	c = c.asTester(t)
	d := &desktop{account: c.account, credential: lookupTester(t), directory: c.ownDir(t), client: &c}
	d.startDisplay(t, "-noreset") // Usually, a desktop always has other clients, so its server does not reset itself.
	d.startSound(t)
	d.configureXpra(t, "opengl = no\n") // Xpra would look for it for a long time.
	return d
}

// command returns a command that runs a program as the user, outside of any session.
func (d *desktop) command(name string, args ...string) *exec.Cmd {
	if d.client != nil {
		return d.client.program(name, args...)
	}
	cmd := exec.Command(name, args...)
	cmd.Dir = "/"
	if d.credential != nil {
		cmd.Env = append(os.Environ(), "HOME="+d.account.HomeDir, "USER="+d.account.Username, "XDG_RUNTIME_DIR=/run/user/"+d.account.Uid)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: d.credential}
	}
	return cmd
}

// output runs a program of the user and returns what it has written.
func (d *desktop) output(name string, args ...string) (string, error) {
	out, err := d.command(name, args...).CombinedOutput()
	if err != nil {
		err = fmt.Errorf("%s: %w\n%s", name, err, out)
	}
	return string(out), err
}

// run runs a program of the user, which must not fail.
func (d *desktop) run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := d.output(name, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// startDisplay starts an X server that keeps its two screens in memory, and that requires a cookie. The environment variables
// tell pallium and all other programs to use the first one.
func (d *desktop) startDisplay(t *testing.T, options ...string) {
	t.Helper()
	d.cookie = make([]byte, 16)
	rand.Read(d.cookie)
	addCookie := func(name, display string) string {
		path := filepath.Join(d.directory, name)
		d.run(t, "xauth", "-f", path, "add", display, "MIT-MAGIC-COOKIE-1", hex.EncodeToString(d.cookie))
		return path
	}
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	// The server chooses its number. It accepts every cookie in the file.
	options = append([]string{
		"-displayfd", "3", "-screen", "0", "1280x800x24", "-screen", "1", "640x480x24", "-nolisten", "tcp", "-auth", addCookie("server", ":0"),
	}, options...)
	cmd := d.command("Xvfb", options...)
	startProcess(t, cmd, func(cmd *exec.Cmd) { cmd.ExtraFiles = []*os.File{write} })
	write.Close()
	read.SetReadDeadline(time.Now().Add(waitTime))
	number, err := bufio.NewReader(read).ReadString('\n')
	if err != nil {
		t.Fatalf("the X server does not start: %v", err)
	}
	d.display = ":" + strings.TrimSpace(number)
	t.Setenv("DISPLAY", d.display)
	t.Setenv("XAUTHORITY", addCookie("client", d.display))
}

// socket returns the path of the socket of the X server.
func (d *desktop) socket() string { return "/tmp/.X11-unix/X" + strings.TrimPrefix(d.display, ":") }

// awaitWindow waits until a window with the given title is visible on the display of the user, and returns its ID.
func (d *desktop) awaitWindow(f *frontEnd, title string) (id string) {
	f.t.Helper()
	f.whileRunning(func() error {
		windows, err := d.output("xwininfo", "-root", "-tree")
		if err != nil {
			return err // for example because a window has disappeared meanwhile
		}
		for line := range strings.Lines(windows) {
			before, _, found := strings.Cut(line, `"`+title+`"`)
			if !found {
				continue
			}
			id = strings.TrimSpace(before)
			// Programs with GTK have another window with the same title, which never becomes visible.
			if details, err := d.output("xwininfo", "-id", id); err != nil {
				return err
			} else if strings.Contains(details, "Map State: IsViewable") {
				return nil
			}
		}
		return fmt.Errorf("there is no window with the title %q:\n%s", title, windows)
	})
	return id
}

// awaitColor waits until the display of the user contains an area of this size, in pixels, with approximately the given
// color. A remote display can reduce the quality while the content changes.
func (d *desktop) awaitColor(f *frontEnd, want color.NRGBA, size int) {
	f.t.Helper()
	f.whileRunning(func() error {
		out, err := d.command("xwd", "-root", "-silent").Output()
		if err != nil {
			return fmt.Errorf("xwd: %w", err)
		}
		found, err := countPixels(out, want)
		if err != nil {
			f.t.Fatal(err)
		}
		if found < size {
			return fmt.Errorf("only %d pixels have the color %v, want %d", found, want, size)
		}
		return nil
	})
}

// countPixels returns the number of pixels with approximately the given color in an image of xwd, see XWDFile.h.
func countPixels(image []byte, want color.NRGBA) (int, error) {
	const (
		headerFields = 25
		colorSize    = 12
		tolerance    = 12
	)
	var header [headerFields]uint32
	if _, err := binary.Decode(image, binary.BigEndian, &header); err != nil {
		return 0, err
	}
	size, version, width, height, colors := int(header[0]), header[1], int(header[4]), int(header[5]), int(header[19])
	pixelSize, lineSize := int(header[11]/8), int(header[12]) // The program stores a pixel in three or four bytes.
	start := size + colors*colorSize
	if version != 7 || pixelSize < 3 || lineSize < width*pixelSize || len(image) < start+height*lineSize {
		return 0, fmt.Errorf("the image of the display has an unknown format: %v", header)
	}
	count := 0
	near := func(a, b uint8) bool { return max(a, b)-min(a, b) <= tolerance }
	for y := range height {
		line := image[start+y*lineSize:]
		for x := range width {
			if pixel := line[x*pixelSize:]; near(pixel[0], want.B) && near(pixel[1], want.G) && near(pixel[2], want.R) {
				count++
			}
		}
	}
	return count, nil
}

// startSound starts the PulseAudio daemon of the user and returns it.
func (d *desktop) startSound(t *testing.T) *frontEnd {
	t.Helper()
	path := filepath.Join(d.directory, "daemon.pa")
	writeFile(t, path, usePulseAudio)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	// Without this, the daemon would ask systemd for a priority, which it does not get.
	cmd := d.command("pulseaudio", "-n", "--daemonize=no", "--use-pid-file=no", "--exit-idle-time=-1", "--realtime=no", "--high-priority=no", "-F", path)
	f := startProcess(t, cmd, nil)
	t.Cleanup(func() {
		f.cmd.Process.Signal(syscall.SIGTERM) // In contrast to a killed daemon, this one removes its socket.
		f.wait()
	})
	f.whileRunning(func() error { _, err := d.output("pactl", "info"); return err })
	return f
}

// tone returns samples of a sine wave.
func tone(duration time.Duration) []byte {
	samples := make([]int16, int(duration.Seconds()*sampleRate))
	for i := range samples {
		samples[i] = int16(12000 * math.Sin(2*math.Pi*toneFrequency*float64(i)/sampleRate))
	}
	var data bytes.Buffer
	binary.Write(&data, binary.NativeEndian, samples)
	return data.Bytes()
}

// quit closes a window as the user would do it, until its program ends, which must be a success. Chromium asks whether it should
// really end if it has not quite completed a download. The key Escape answers this question with no.
func (d *desktop) quit(f *frontEnd, window string) {
	f.t.Helper()
	const answerTime = 15 * time.Second
	for deadline := time.Now().Add(f.patience); time.Now().Before(deadline); {
		_, err := d.output("python3", "-c", closeScript, window)
		select {
		case <-f.ended:
			if status := f.wait(); status != 0 {
				f.t.Errorf("the program has ended with the status %d", status)
			}
			return
		case <-time.After(answerTime):
			if err != nil {
				f.t.Log(err)
			}
		}
		if _, err := d.output("python3", "-c", typeScript, window, "\x1b"); err != nil {
			f.t.Log(err)
		}
	}
	f.t.Fatal("the program does not end although the user has closed its window")
}

// sound describes a recording.
type sound struct {
	duration time.Duration // of the parts that are not silent
	share    float64       // the part of the energy that has the frequency of the tone
}

func analyze(recording []byte) sound {
	const (
		blockSize = sampleRate / 100
		threshold = 100 // for the average square of a sample
	)
	samples := make([]int16, len(recording)/2)
	binary.Read(bytes.NewReader(recording), binary.NativeEndian, samples)
	blocks, total, tone := 0, 0.0, 0.0
	for ; len(samples) >= blockSize; samples = samples[blockSize:] {
		var energy, sine, cosine float64
		for i, sample := range samples[:blockSize] {
			angle := 2 * math.Pi * toneFrequency * float64(i) / sampleRate
			energy += float64(sample) * float64(sample)
			sine += float64(sample) * math.Sin(angle)
			cosine += float64(sample) * math.Cos(angle)
		}
		if energy >= threshold*blockSize {
			blocks++
			total += energy
			tone += 2 * (sine*sine + cosine*cosine) / blockSize
		}
	}
	if blocks == 0 {
		return sound{}
	}
	return sound{time.Duration(blocks) * time.Second * blockSize / sampleRate, tone / total}
}

// soundFormat contains the arguments with which programs play and record sound in the format of the tone.
var soundFormat = []string{"--raw", "--format=s16ne", fmt.Sprint("--rate=", sampleRate), "--channels=1"}

// expectTone checks that the user hears the tone, while the function plays it.
func (d *desktop) expectTone(t *testing.T, duration time.Duration, play func()) {
	t.Helper()
	cmd := d.command("parec", append([]string{"--device=out.monitor", "--latency-msec=50"}, soundFormat...)...)
	recorder := startProcess(t, cmd, nil)
	recorder.patience = desktopTime
	recorder.whileRunning(func() error {
		if recorder.text() == "" {
			return errors.New("the recording does not begin")
		}
		return nil
	})
	play()
	var got sound
	recorder.whileRunning(func() error {
		if got = analyze([]byte(recorder.text())); got.duration < duration*3/4 {
			return fmt.Errorf("the user has only heard %+v", got)
		}
		return nil
	})
	if got.share < 0.7 {
		t.Errorf("the user has heard something else than the tone: %+v", got)
	}
	recorder.signal(syscall.SIGTERM)
	recorder.wait()
	t.Logf("The user has heard %+v", got)
}

// TestAnalysis checks the functions with which the other tests examine sound and images.
func TestAnalysis(t *testing.T) {
	const duration = time.Second
	data := tone(duration)
	silence := make([]byte, len(data))
	noise := make([]byte, len(data))
	rand.Read(noise)
	for name, test := range map[string]struct {
		recording          []byte
		duration           time.Duration
		minShare, maxShare float64
	}{
		"tone":    {data, duration, 0.99, 1.01},
		"pauses":  {bytes.Join([][]byte{silence, data, silence}, nil), duration, 0.99, 1.01},
		"noise":   {noise, duration, 0, 0.1},
		"silence": {silence, 0, 0, 0},
		"nothing": {nil, 0, 0, 0},
	} {
		if got := analyze(test.recording); got.duration != test.duration || got.share < test.minShare || got.share > test.maxShare {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

// newSessionCheck starts a check for the sessions, which also includes the sockets of X servers.
func (d *desktop) newSessionCheck(t *testing.T) *leakCheck {
	t.Helper()
	pallium(t, "exec", "{}", "true").expect(t, 0, "", "")
	return newLeakCheck(t, runtimeDir(t), "/tmp/.X11-unix")
}

// currentUser returns the name of the user who runs the programs in a session if the profile does not say anything else.
func currentUser(t *testing.T) string {
	t.Helper()
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return current.Username
}

// startSession runs a profile like startWaiting, but has more patience.
func (d *desktop) startSession(t *testing.T, args ...string) *frontEnd {
	t.Helper()
	f := startPallium(t, append([]string{"run"}, args...)...)
	f.patience = desktopTime
	t.Cleanup(f.end)
	f.waitForText("ready\n")
	return f
}
