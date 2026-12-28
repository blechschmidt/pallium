package vm

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// Every integration test must belong to a shard. Otherwise, it would never run.
func TestShardsCoverAllTests(t *testing.T) {
	shards, err := LoadShards(filepath.Join("../..", ShardsFile))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(filepath.Join("../..", ShardsFile))
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	used := make(map[string]bool)
	for _, file := range files {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range parsed.Decls {
			f, ok := declaration.(*ast.FuncDecl)
			if !ok || f.Recv != nil || !strings.HasPrefix(f.Name.Name, "Test") || f.Name.Name == "TestMain" {
				continue
			}
			covered := false
			for _, s := range shards {
				// Only the part before the first slash applies to the name of the test itself.
				top, _, _ := strings.Cut(s.Tests, "/")
				if regexp.MustCompile(top).MatchString(f.Name.Name) {
					covered, used[s.Name] = true, true
				}
			}
			if !covered {
				t.Errorf("%s in %s does not belong to a shard in %s", f.Name.Name, filepath.Base(file), ShardsFile)
			}
		}
	}
	for _, s := range shards {
		if !used[s.Name] {
			t.Errorf("shard %s does not contain any test", s.Name)
		}
	}
}

func TestLoadShardsErrors(t *testing.T) {
	for name, content := range map[string]string{
		"no shards":                               `[]`,
		"unknown field":                           `[{"name": "a", "group": "g", "tests": "x", "sudo": true}]`,
		"invalid name":                            `[{"name": "../a", "group": "g", "tests": "x"}]`,
		"no tests":                                `[{"name": "a", "group": "g"}]`,
		"invalid regular expression":              `[{"name": "a", "group": "g", "tests": "("}]`,
		"unknown user":                            `[{"name": "a", "group": "g", "tests": "x", "user": "nobody"}]`,
		"reboot timer without root":               `[{"name": "a", "group": "g", "tests": "x", "user": "tester", "reboot_timer": true}]`,
		"two shards with the same name":           `[{"name": "a", "group": "g", "tests": "x"}, {"name": "a", "group": "g", "tests": "y"}]`,
		"no group":                                `[{"name": "a", "tests": "x"}]`,
		"invalid group":                           `[{"name": "a", "group": "A B", "tests": "x"}]`,
		"a shard and a group with the same name":  `[{"name": "a", "group": "g", "tests": "x"}, {"name": "g", "group": "h", "tests": "y"}]`,
		"a shard with the same name as its group": `[{"name": "a", "group": "a", "tests": "x"}]`,
	} {
		path := filepath.Join(t.TempDir(), "shards.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if shards, err := LoadShards(path); err == nil {
			t.Errorf("%s: no error, got %+v", name, shards)
		}
	}
}

func TestSelectShards(t *testing.T) {
	all := []Shard{
		{Name: "a", Group: "x"}, {Name: "b", Group: "y"}, {Name: "c", Group: "x"}, {Name: "d", Group: "z"}, {Name: "e", Group: "z", Optional: true},
	}
	names := func(shards []Shard) (s string) {
		for _, shard := range shards {
			s += shard.Name
		}
		return s
	}
	for _, test := range []struct {
		names []string
		want  string
	}{{nil, "abcd"}, {[]string{"c", "a"}, "ac"}, {[]string{"x"}, "ac"}, {[]string{"z", "a", "x"}, "acde"}, {[]string{"e"}, "e"}} {
		if got, err := SelectShards(all, test.names); err != nil || names(got) != test.want {
			t.Errorf("SelectShards(%v) = %v, %v, want %s", test.names, got, err, test.want)
		}
	}
	if _, err := SelectShards(all, []string{"a", "unknown"}); err == nil {
		t.Error("no error for an unknown name")
	}
	if names(all) != "abcde" {
		t.Errorf("the original list was changed: %v", all)
	}
	if got := Groups(all); !slices.Equal(got, []string{"x", "y", "z"}) {
		t.Errorf("Groups = %q", got)
	}
}

func TestShardTimeouts(t *testing.T) {
	s := Shard{Name: "a", Tests: "x", RebootTimer: true}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, a := range []accelerator{kvm, tcg} {
		o := s.timeouts(a)
		if !(o.test < o.timer && o.timer < o.service && o.service < o.harness && o.harness < o.qemu) {
			t.Errorf("%s: wrong order: %+v", a, o)
		}
	}
	command := s.command(s.timeouts(kvm))
	if want := "'/opt/pallium-test/payload/bin/with-reboot-timer' '-after=11m0s' '-check=tcp://10.0.2.100:7' '--' " +
		"'/opt/pallium-test/payload/bin/integration.test' '-test.v'"; !strings.HasPrefix(command, want) {
		t.Errorf("command = %s", command)
	}
	s.RebootTimer = false
	if command := s.command(s.timeouts(kvm)); strings.Contains(command, "with-reboot-timer") {
		t.Errorf("command = %s, want no reboot timer", command)
	}
}

func TestInterpretResult(t *testing.T) {
	const none = -1
	for _, test := range []struct {
		s        string
		status   Status
		exitCode int
	}{
		{"success exited 0\n", Passed, 0},
		{"exit-code exited 1\n", Failed, 1},
		{"exit-code exited 124\n", Rebooted, 124},
		{"exit-code exited 125\n", Broken, 125},
		{"signal killed KILL\n", Failed, none},
		{"core-dump dumped SEGV", Failed, none},
		{"oom-kill killed KILL", Failed, none},
		{"timeout killed TERM\n", TimedOut, none},
		{"timeout exited 143\n", TimedOut, 143},
		{"success killed TERM\n", Failed, none},
		{"success killed HUP\n", Failed, none},
		{"missing\n", Broken, none},
		{"", Broken, none},
	} {
		got := interpretResult(test.s)
		exitCode := none
		if got.ExitCode != nil {
			exitCode = *got.ExitCode
		}
		if got.Status != test.status || exitCode != test.exitCode || (got.Message == "") != (test.status == Passed) {
			t.Errorf("interpretResult(%q) = %q, %d, %q, want %q, %d", test.s, got.Status, exitCode, got.Message, test.status,
				test.exitCode)
		}
	}
}

func TestCountTests(t *testing.T) {
	var r Result
	r.countTests([]byte(`=== RUN   TestA
    a_test.go:1: --- PASS: not a result
--- FAIL: TestA (0.10s)
    --- PASS: TestA/one (0.00s)
    --- FAIL: TestA/two (0.10s)
        --- SKIP: TestA/two/three (0.00s)
--- PASS: TestB (0.00s)
FAIL
`))
	if r.Passed != 2 || r.Failed != 2 || r.Skipped != 1 {
		t.Errorf("passed %d, failed %d, skipped %d, want 2, 2, 1", r.Passed, r.Failed, r.Skipped)
	}

	const passed = "--- PASS: TestA (0.00s)\n"
	for _, test := range []struct {
		before Status
		log    string
		want   Status
	}{
		{Passed, passed + "PASS\n", Passed},
		{Passed, "PASS\n", Failed},
		{Passed, "--- SKIP: TestA (0.00s)\nPASS\n", Failed},
		// The regular expression for the subtests does not match any.
		{Passed, passed + "testing: warning: no tests to run\nPASS\n", Failed},
		{Passed, passed + "    a_test.go:1: testing: warning: no tests to run\nPASS\n", Passed},
		{TimedOut, "", TimedOut},
	} {
		r := Result{Outcome: Outcome{Status: test.before}}
		if r.countTests([]byte(test.log)); r.Status != test.want {
			t.Errorf("%q: %s instead of %s (%s)", test.log, r.Status, test.want, r.Message)
		}
	}
}

func TestPrefixWriter(t *testing.T) {
	var out bytes.Buffer
	lines := &lineWriter{w: &out}
	a, b := lines.withPrefix("[a] "), lines.withPrefix("[b] ")
	a.Write([]byte("first "))
	b.Write([]byte("other\n"))
	a.Write([]byte("line\nsecond line\nincomplete"))
	a.flush()
	a.flush()
	if want := "[b] other\n[a] first line\n[a] second line\n[a] incomplete\n"; out.String() != want {
		t.Errorf("output = %q, want %q", &out, want)
	}
}

func TestSlots(t *testing.T) {
	h := newTestHarness(t)
	r := reservation{CPUs: 1, Memory: 1} // fits everywhere
	a, err := h.acquireSlot(t.Context(), "a", r)
	if err != nil {
		t.Fatal(err)
	}
	machines := h.path("machines")
	check := func(want int) {
		t.Helper()
		if running, err := runningMachines(machines); err != nil || len(running) != want {
			t.Errorf("running machines = %+v, %v, want %d", running, err, want)
		}
	}
	check(1)
	// This is what remains if the process of the harness was killed.
	stale := filepath.Join(machines, "stale")
	if err := os.Mkdir(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lock", "reservation.json", "disk.qcow2"} {
		if err := os.WriteFile(filepath.Join(stale, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check(1)
	if _, err := os.Stat(stale); err == nil {
		t.Error("the files of the stopped machine still exist")
	}
	if err := a.release(); err != nil {
		t.Error(err)
	}
	check(0)
}

// Memory can be missing for some time. This is only a reason to give up as long as there is no machine that could release some.
func TestIdleTime(t *testing.T) {
	var idle idleTime
	begin := time.Now()
	for _, step := range []struct {
		minute    int
		isRunning bool
		want      int
	}{
		{0, false, 0}, {3, false, 3}, {4, true, 0}, {90, false, 0}, {99, false, 9}, {100, true, 0}, {101, true, 0}, {150, false, 0}, {161, false, 11},
	} {
		if got := idle.update(step.isRunning, begin.Add(time.Duration(step.minute)*time.Minute)); got != time.Duration(step.want)*time.Minute {
			t.Errorf("minute %d: no machine has been running for %v, want %d minutes", step.minute, got, step.want)
		}
	}
}

// Without enough memory, no shard runs, and only the first one waits.
func TestNoMemory(t *testing.T) {
	h := newTestHarness(t)
	h.idle.update(false, time.Now().Add(-h.patience))
	for range 2 {
		if s, err := h.acquireSlot(t.Context(), "a", reservation{CPUs: 1, Memory: 1 << 60}); err == nil || !strings.Contains(err.Error(), "too little free memory") {
			t.Errorf("got the slot %v and the error %v", s, err)
		}
	}
	// This one still fits, and afterwards the time begins again.
	s, err := h.acquireSlot(t.Context(), "a", reservation{CPUs: 1, Memory: 1})
	if err != nil {
		t.Fatal(err)
	}
	s.release()
	if idle := h.idle.update(false, time.Now()); idle != 0 {
		t.Errorf("no machine has been running for %v", idle)
	}
}

func TestPatience(t *testing.T) {
	t.Setenv(CacheEnv, t.TempDir())
	for value, want := range map[string]time.Duration{"": defaultPatience, "2h30m": 150 * time.Minute} {
		t.Setenv(PatienceEnv, value)
		if h, err := NewHarness(t.Logf); err != nil || h.patience != want {
			t.Errorf("%q: got the harness %+v and the error %v, want %v", value, h, err, want)
		}
	}
	t.Setenv(PatienceEnv, "long")
	if _, err := NewHarness(t.Logf); err == nil || !strings.Contains(err.Error(), PatienceEnv) {
		t.Errorf("got the error %v", err)
	}
}

func TestStartOrder(t *testing.T) {
	shards := []Shard{{TimeoutSeconds: 600}, {TimeoutSeconds: 1200}, {TimeoutSeconds: 600}, {TimeoutSeconds: 900}, {TimeoutSeconds: 1200}, {TimeoutSeconds: 600}}
	if got, want := startOrder(shards), []int{1, 4, 3, 0, 2, 5}; !slices.Equal(got, want) {
		t.Errorf("got the order %v, want %v", got, want)
	}
}

func TestClean(t *testing.T) {
	h := newTestHarness(t)
	old := time.Now().Add(-24 * time.Hour)
	want := map[string]bool{ // whether the path still exists afterwards
		"images/" + ImageKey() + "/disk.qcow2":       true,
		"images/0123456789abcdef/disk.qcow2":         false,
		"images/0123456789abcdef.lock":               true,
		"images/" + ImageKey() + ".tmp-1/disk.qcow2": false,
		"downloads/" + baseImage.Name():              true,
		"downloads/0123456789ab-old.img":             false,
		"machines/killed-1/disk.qcow2":               false,
		temporaryPrefix + "payload-1/shard.sh":       false,
		temporaryPrefix + "payload-2/shard.sh":       true, // in use
		"other-files/notes.txt":                      true,
	}
	for name := range want {
		file := h.path(name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o700), os.WriteFile(file, nil, 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{temporaryPrefix + "payload-1", "other-files"} {
		if err := os.Chtimes(h.path(name), old, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.Clean(t.Context()); err != nil {
		t.Fatal(err)
	}
	for name, exists := range want {
		if _, err := os.Stat(h.path(name)); (err == nil) != exists {
			t.Errorf("%s exists: %v, want %v", name, err == nil, exists)
		}
	}
}

// Two processes must not write to the same log directory.
func TestRunShardLogsInUse(t *testing.T) {
	h := newTestHarness(t)
	logDir := t.TempDir()
	lock, err := tryLock(filepath.Join(logDir, ".a.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	log := filepath.Join(logDir, "a", "output.log")
	if err := errors.Join(os.Mkdir(filepath.Dir(log), 0o700), os.WriteFile(log, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	continues := false
	result := h.runShard(t.Context(), &environment{image: &Image{}}, tcg, Shard{Name: "a"}, logDir, &lineWriter{w: io.Discard}, func() { continues = true })
	if !continues {
		t.Error("the other shards would wait forever")
	}
	if result.Status != Broken || !strings.Contains(result.Message, "another process") {
		t.Errorf("result = %+v, want an error", result)
	}
	if _, err := os.Stat(log); err != nil {
		t.Errorf("the logs of the other process were deleted: %v", err)
	}
}

func TestImageKey(t *testing.T) {
	key := ImageKey()
	if len(key) != 16 || key != ImageKey() {
		t.Errorf("the key is not stable: %s, %s", key, ImageKey())
	}
	original := tools[0].SHA256
	defer func() { tools[0].SHA256 = original }()
	tools[0].SHA256 = strings.Repeat("0", 64)
	if ImageKey() == key {
		t.Error("the key does not depend on the tools")
	}
}

// A syntax error in a script would otherwise only be noticed in the guest, after several minutes.
func TestScriptSyntax(t *testing.T) {
	for _, script := range []string{"provision/provision.sh", "guest/shard.sh"} {
		if out, err := exec.Command("sh", "-n", script).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", script, err, out)
		}
	}
}

func TestQEMUArgs(t *testing.T) {
	o := machineOptions{name: "test", disk: "/a,b/disk.qcow2", logDir: "/logs", cpus: 2, memory: 1024, serial: "ds=nocloud;s=http://x/"}
	offline := strings.Join(qemuArgs(tcg, o), " ")
	o.internet = true
	online := strings.Join(qemuArgs(kvm, o), " ")
	for _, test := range []struct{ name, args, want string }{
		{"comma in a path", offline, "file=/a,,b/disk.qcow2,format=qcow2"},
		{"no internet access", offline, ",restrict=on,ipv6=off"},
		{"only local connections", offline, "hostfwd=tcp:127.0.0.1:0-:22"},
		{"software emulation", offline, "-accel tcg,"},
		{"hardware virtualization", online, "-accel kvm -cpu host"},
		{"product name", online, "product=pallium-test-vm,serial=ds=nocloud;s=http://x/"},
	} {
		if !strings.Contains(test.args, test.want) {
			t.Errorf("%s: %q is missing in %s", test.name, test.want, test.args)
		}
	}
	if strings.Contains(online, "restrict") || strings.Contains(online, "ipv6=off") {
		t.Errorf("no internet access: %s", online)
	}
}

func TestForwardedPortPattern(t *testing.T) {
	output := `Hub -1 (#net064):
  Protocol[State]    FD  Source Address  Port   Dest. Address  Port RecvQ SendQ
  TCP[ESTABLISHED]   12       127.0.0.1 38398       10.0.2.15    22     0     0
  TCP[HOST_FORWARD]  10       127.0.0.1 38397       10.0.2.15    22     0     0
`
	if match := hostForward.FindStringSubmatch(output); match == nil || match[1] != "38397" {
		t.Errorf("match = %q, want port 38397", match)
	}
}

func TestCheckKVM(t *testing.T) {
	if err := checkKVM(filepath.Join(t.TempDir(), "kvm")); err == nil {
		t.Error("no error although the device does not exist")
	}
	if err := checkKVM("/dev/null"); err == nil {
		t.Error("no error although the device is not KVM")
	}
}

func TestChooseAccelerator(t *testing.T) {
	for value, want := range map[string]accelerator{"tcg": tcg, "kvm": kvm} {
		t.Setenv(AccelEnv, value)
		if got, err := chooseAccelerator(); got != want || err != nil {
			t.Errorf("%s: %v, %v", value, got, err)
		}
	}
	t.Setenv(AccelEnv, "fast")
	if got, err := chooseAccelerator(); err == nil {
		t.Errorf("no error for an unknown accelerator, got %v", got)
	}
}
