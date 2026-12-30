package vm

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blechschmidt/pallium/test/vm/guard"
	"github.com/blechschmidt/pallium/test/vm/reboottimer"
)

// A Status says how the tests of a shard ended.
type Status string

const (
	// Passed means that all tests have passed, and that at least one was run.
	Passed Status = "passed"
	// Failed means that the test binary reported a failure, or that it did not run any tests.
	Failed Status = "failed"
	// TimedOut means that the tests did not end in time.
	TimedOut Status = "timed out"
	// Rebooted means that the reboot timer was not cancelled, so the guest was restarted or is about to be.
	Rebooted Status = "rebooted"
	// Broken means that the harness could not run the tests or get their result.
	Broken Status = "error"
)

// An Outcome describes how the tests of a shard ended.
type Outcome struct {
	Status  Status `json:"status"`
	Message string `json:"message,omitempty"` // explanation, unless the tests have passed
	// ExitCode is the exit status of the test program. It is nil if a signal ended the program, or if the harness could
	// not get the status.
	ExitCode *int `json:"exit_code"`
}

// A Result describes the tests of a shard. It is written to result.json in the directory of the shard.
type Result struct {
	Shard string `json:"shard"`
	Group string `json:"group,omitempty"`
	Outcome
	Seconds float64 `json:"seconds"` // from the start of the machine to its end, without the wait for free resources
	Passed  int     `json:"passed"`  // number of tests and subtests
	Failed  int     `json:"failed"`
	Skipped int     `json:"skipped"`
	// Dir contains output.log with the output of the tests, journal.log and console.log with the messages of the guest,
	// qemu.log, and the files that the tests have written to $PALLIUM_TEST_ARTIFACTS in artifacts.
	Dir string `json:"dir"`
}

// RunOptions configure Run.
type RunOptions struct {
	// Repository is the root directory of the module.
	Repository string
	// LogDir receives a directory with logs for each shard.
	LogDir string
	// Release is the path of the executable of a release for the shards that test one. If it is empty, the release is built.
	Release string
	// Jobs limits the number of virtual machines that run at the same time. If it is 0, only the free resources of the
	// system limit it.
	Jobs int
	// Output receives the output of the tests while they are running. Each line starts with the name of the shard.
	Output io.Writer
}

// Run compiles the programs and runs each shard in a virtual machine of its own. The error is not nil if this was not
// possible at all. Failed tests are only reported in the results.
func (h *Harness) Run(ctx context.Context, shards []Shard, options RunOptions) ([]Result, error) {
	accelerator, reason := chooseAccelerator()
	switch {
	case accelerator == "":
		return nil, reason
	case reason != nil:
		h.logf("Using software emulation, which is up to ten times slower: %v", reason)
	default:
		h.logf("Using the accelerator %s", accelerator)
	}
	tmp, err := h.temporaryDir("run")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	environments := make(map[string]*environment)
	for _, shard := range shards {
		if environments[shard.System] == nil {
			if environments[shard.System], err = h.newEnvironment(ctx, shard.System, options, tmp); err != nil {
				return nil, err
			}
		}
	}

	jobs := options.Jobs
	if jobs <= 0 {
		jobs = len(shards)
	}
	semaphore := make(chan struct{}, jobs)
	output := &lineWriter{w: options.Output}
	results := make([]Result, len(shards))
	var wg sync.WaitGroup
	for _, i := range startOrder(shards) {
		semaphore <- struct{}{}
		shard, hasMachine := shards[i], make(chan struct{})
		wg.Go(func() {
			defer func() { <-semaphore }()
			start := time.Now()
			result := h.runShard(ctx, environments[shard.System], accelerator, shard, options.LogDir, output, sync.OnceFunc(func() {
				start = time.Now()
				close(hasMachine)
			}))
			duration := time.Since(start)
			result.Seconds = duration.Seconds()
			if err := os.WriteFile(filepath.Join(result.Dir, "result.json"), marshalIndent(result), 0o600); err != nil {
				h.logf("[%s] %v", shard.Name, err)
			}
			h.logf("[%s] Result: %s in %v (%d passed, %d failed, %d skipped) %s", shard.Name, result.Status,
				duration.Round(time.Second), result.Passed, result.Failed, result.Skipped, result.Message)
			results[i] = result
		})
		<-hasMachine // The next shard must not get the resources first for which this one waits.
	}
	wg.Wait()
	return results, nil
}

// An environment is what the machines of several shards have in common.
type environment struct {
	image   *Image
	payload string // path of the directory
}

// newEnvironment prepares the golden image with all programs, or that of a distribution with the release. A directory receives the
// files that are only for this run.
func (h *Harness) newEnvironment(ctx context.Context, system string, options RunOptions, dir string) (*environment, error) {
	if system == "" {
		image, err := h.Image(ctx)
		if err != nil {
			return nil, err
		}
		payload := filepath.Join(dir, "payload")
		return &environment{image, payload}, h.buildPayload(ctx, options.Repository, payload)
	}
	imageDir := filepath.Join(dir, system)
	if err := os.Mkdir(imageDir, 0o700); err != nil {
		return nil, err
	}
	image, err := h.systemImage(ctx, system, imageDir)
	if err != nil {
		return nil, err
	}
	payload := filepath.Join(dir, "release")
	if _, err := os.Stat(payload); err == nil {
		return &environment{image, payload}, nil // It is the same for all distributions.
	}
	return &environment{image, payload}, h.buildReleasePayload(ctx, options.Repository, options.Release, payload)
}

// startOrder returns the indexes of the shards in the order in which they start. The first ones are those with the longest time
// limits. At the end, one of them would run for a long time while there is nothing left for the other machines.
func startOrder(shards []Shard) []int {
	order := make([]int, len(shards))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(shards[b].TimeoutSeconds, shards[a].TimeoutSeconds) })
	return order
}

// runShard runs a shard in a new virtual machine. It calls the function once the machine exists, or if there will not be any.
func (h *Harness) runShard(
	ctx context.Context, e *environment, a accelerator, shard Shard, logDir string, output *lineWriter, hasMachine func(),
) (result Result) {
	defer hasMachine()
	result = Result{Shard: shard.Name, Group: shard.Group, Outcome: Outcome{Status: Broken}, Dir: filepath.Join(logDir, shard.Name)}
	fail := func(err error) Result {
		result.Message = err.Error()
		return result
	}
	lock, err := tryLock(filepath.Join(logDir, "."+shard.Name+".lock"))
	if err != nil {
		return fail(err)
	}
	if lock == nil {
		return fail(fmt.Errorf("another process writes its logs to %s, choose a different directory", result.Dir))
	}
	defer lock.Close()
	if err := errors.Join(os.RemoveAll(result.Dir), os.MkdirAll(result.Dir, 0o700)); err != nil {
		return fail(err)
	}
	timeouts := shard.timeouts(a)
	m, err := h.startTestMachine(ctx, e.image, a, machineOptions{
		name:     shard.Name,
		cpus:     shard.CPUs,
		memory:   shard.Memory,
		internet: shard.Internet,
		logDir:   result.Dir,
		timeout:  timeouts.qemu,
	})
	hasMachine()
	if err != nil {
		return fail(err)
	}
	defer func() {
		if err := m.close(); err != nil {
			h.logf("[%s] %v", shard.Name, err)
		}
	}()
	runCtx, cancel := context.WithTimeout(ctx, timeouts.harness)
	defer cancel()
	result.Outcome = m.runTests(runCtx, e.payload, shard, timeouts, output)
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}

	if err := m.collectLogs(ctx, result.Dir); err != nil {
		h.logf("[%s] The logs are incomplete: %v", shard.Name, err)
	}
	log, err := os.ReadFile(filepath.Join(result.Dir, "output.log"))
	if err != nil {
		h.logf("[%s] %v", shard.Name, err)
	}
	result.countTests(log)
	return result
}

// startTestMachine starts a virtual machine with a temporary copy of the image. The caller must close it.
func (h *Harness) startTestMachine(ctx context.Context, image *Image, a accelerator, options machineOptions) (m *machine, err error) {
	q, err := h.findQEMU(ctx)
	if err != nil {
		return nil, err
	}
	slot, err := h.acquireSlot(ctx, options.name, newReservation(a, options.cpus, options.memory))
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			slot.release()
		}
	}()
	// Changes are written to this file, and everything else is read from the image.
	options.disk, options.seed = filepath.Join(slot.dir, "disk.qcow2"), image.seed
	if err := q.runImg(ctx, "create", "-q", "-f", "qcow2", "-b", image.disk, "-F", "qcow2", options.disk, diskSize); err != nil {
		return nil, err
	}
	m, err = h.startMachine(ctx, image, slot, options)
	if err != nil {
		return nil, err
	}
	m.logf("Started a virtual machine with %d CPUs and %d MiB of memory", options.cpus, options.memory)
	return m, nil
}

// close ends the machine and deletes its files.
func (m *machine) close() error { return errors.Join(m.stop(), m.slot.release()) }

// runTests runs the tests in the guest and waits until they have ended.
func (m *machine) runTests(ctx context.Context, payload string, shard Shard, timeouts shardTimeouts, output *lineWriter) Outcome {
	fail := func(err error) Outcome { return Outcome{Status: Broken, Message: err.Error()} }
	started := time.Now()
	bootID, err := m.waitForGuest(ctx, "")
	if err != nil {
		return fail(err)
	}
	if err := m.finishBoot(ctx); err != nil {
		return fail(err)
	}
	m.logf("The guest is ready after %v", time.Since(started).Round(time.Second))
	if err := m.installPayload(ctx, payload); err != nil {
		return fail(err)
	}
	start := fmt.Sprintf("cd %s && cat > command.sh && sh shard.sh start %s %d $PWD/command.sh", payloadDir, shard.User,
		int(timeouts.service.Seconds()))
	if err := m.run(ctx, start, strings.NewReader("exec "+shard.command(timeouts)+"\n"), nil); err != nil {
		return fail(err)
	}

	log, err := os.Create(filepath.Join(m.options.logDir, "output.log"))
	if err != nil {
		return fail(err)
	}
	defer log.Close()
	live := output.withPrefix("[" + shard.Name + "] ")
	defer live.flush()
	var written countingWriter
	for {
		var result bytes.Buffer
		err := m.follow(ctx, int64(written), io.MultiWriter(log, live, &written), &result)
		if err == nil {
			return interpretResult(result.String())
		}
		// The network of the guest may be interrupted during a test, or it is restarting.
		m.logf("Lost the connection, trying again: %v", err)
		currentID, err := m.waitForGuest(ctx, "")
		switch {
		case ctx.Err() != nil:
			return Outcome{Status: TimedOut, Message: fmt.Sprintf("the harness has stopped waiting for the tests: %v", err)}
		case err != nil:
			return fail(err)
		case currentID != bootID:
			return Outcome{Status: Rebooted, Message: m.rebootReason(ctx)}
		}
	}
}

// collectLogs copies the logs of the guest into a directory. They are complete, even if the connection was lost during
// the tests.
func (m *machine) collectLogs(ctx context.Context, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	for {
		// The reboot timer may restart the guest at any time.
		if _, err := m.waitForGuest(ctx, ""); err != nil {
			return err
		}
		err := m.download(ctx, "sh "+payloadDir+"/shard.sh collect", dir)
		if !errors.Is(err, errConnectionLost) {
			return err
		}
	}
}

// command returns the command line that runs the tests in the guest.
func (s *Shard) command(timeouts shardTimeouts) string {
	args := s.program
	if args == nil {
		args = []string{
			payloadDir + "/bin/integration.test", "-test.v", "-test.count=1",
			"-test.timeout=" + timeouts.test.String(), "-test.run=" + s.Tests,
		}
	}
	if s.RebootTimer {
		args = append([]string{
			payloadDir + "/bin/with-reboot-timer", "-after=" + timeouts.timer.String(), "-check=tcp://" + guard.Beacon, "--",
		}, args...)
	}
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = quote(arg)
	}
	return strings.Join(quoted, " ")
}

// follow copies the output of the tests, starting at an offset, until they have ended.
func (m *machine) follow(ctx context.Context, offset int64, output, result io.Writer) error {
	return m.runWithStderr(ctx, fmt.Sprintf("sh %s/shard.sh follow %d", payloadDir, offset), nil, output, result)
}

// interpretResult interprets the result that systemd reports, for example "exit-code exited 1".
func interpretResult(s string) Outcome {
	fields := strings.Fields(s)
	if len(fields) != 3 {
		return Outcome{Status: Broken, Message: fmt.Sprintf("the result of the tests is unknown: %q", strings.TrimSpace(s))}
	}
	reason, ended, status := fields[0], fields[1], fields[2]
	o := Outcome{Status: Failed}
	if code, err := strconv.Atoi(status); ended == "exited" && err == nil {
		o.ExitCode = &code
	}
	switch {
	case reason == "success" && o.ExitCode != nil: // For systemd, some signals are a success, too, for example SIGTERM.
		o.Status = Passed
	case reason == "timeout":
		o.Status, o.Message = TimedOut, "the tests did not end in time"
	case o.ExitCode == nil:
		o.Message = fmt.Sprintf("the test program was ended by %s (%s)", status, reason)
	case *o.ExitCode == reboottimer.ExitRebooting:
		o.Status = Rebooted
		o.Message = "the reboot timer was not cancelled, because the connection is lost or the tests took too long"
	case *o.ExitCode == reboottimer.ExitRefused:
		o.Status, o.Message = Broken, "the reboot timer could not be armed, so the tests were not run"
	default:
		o.Message = "exit status " + status
	}
	return o
}

// rebootReason explains why the guest was restarted.
func (m *machine) rebootReason(ctx context.Context) string {
	log, err := m.output(ctx, "journalctl --boot=-1 --output=cat --unit="+reboottimer.Unit+".service")
	switch {
	case err != nil:
		return fmt.Sprintf("the virtual machine was restarted, the reason is unknown: %v", err)
	case strings.TrimSpace(log) == "":
		return "the virtual machine was restarted, but not by the reboot timer"
	default:
		return "the reboot timer has restarted the virtual machine"
	}
}

var (
	testLine = regexp.MustCompile(`(?m)^ *--- (PASS|FAIL|SKIP): `)
	// noTests is what the test binary writes if one of its regular expressions, for example that for subtests, does not
	// match anything. In the latter case, the test that should contain them passes.
	noTests = regexp.MustCompile(`(?m)^testing: warning: no tests to run$`)
)

// countTests counts the results in the output of the test binary. If there are none, the shard has failed.
func (r *Result) countTests(log []byte) {
	for _, match := range testLine.FindAllSubmatch(log, -1) {
		switch string(match[1]) {
		case "PASS":
			r.Passed++
		case "FAIL":
			r.Failed++
		case "SKIP":
			r.Skipped++
		}
	}
	if r.Status == Passed && (r.Passed == 0 || noTests.Match(log)) {
		r.Status, r.Message = Failed, "no test was run"
	}
}

// countingWriter counts the bytes that were written.
type countingWriter int64

func (c *countingWriter) Write(p []byte) (int, error) {
	*c += countingWriter(len(p))
	return len(p), nil
}

// lineWriter writes complete lines from several sources, so that they are not mixed up.
type lineWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (w *lineWriter) withPrefix(prefix string) *prefixWriter {
	return &prefixWriter{lines: w, prefix: prefix}
}

// prefixWriter adds a prefix to each line.
type prefixWriter struct {
	lines  *lineWriter
	prefix string
	buffer []byte
}

func (p *prefixWriter) Write(data []byte) (int, error) {
	p.buffer = append(p.buffer, data...)
	end := bytes.LastIndexByte(p.buffer, '\n')
	if end < 0 {
		return len(data), nil
	}
	err := p.print(p.buffer[:end])
	p.buffer = append(p.buffer[:0], p.buffer[end+1:]...)
	return len(data), err
}

// flush writes an incomplete last line.
func (p *prefixWriter) flush() {
	if len(p.buffer) > 0 {
		p.print(p.buffer)
		p.buffer = nil
	}
}

func (p *prefixWriter) print(lines []byte) error {
	var out bytes.Buffer
	for line := range bytes.SplitSeq(lines, []byte("\n")) {
		out.WriteString(p.prefix)
		out.Write(line)
		out.WriteByte('\n')
	}
	p.lines.mu.Lock()
	defer p.lines.mu.Unlock()
	_, err := p.lines.w.Write(out.Bytes())
	return err
}
