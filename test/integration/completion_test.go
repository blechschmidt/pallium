package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/blechschmidt/pallium/internal/terminal"
)

// TestCompletion presses the tab key in an interactive shell. The unit tests of internal/cli check all possibilities.
func TestCompletion(t *testing.T) {
	const packageScript = "/usr/share/bash-completion/bash_completion"
	if _, err := os.Stat(packageScript); err != nil {
		t.Fatalf("this test needs the package bash-completion: %v", err)
	}
	script, err := filepath.Abs("../../extra/completions/bash/pallium")
	if err != nil {
		t.Fatal(err)
	}
	addProfile(t, "completed-profile", `{"sandbox": {"hostname": "completed-host"}}`)

	for name, start := range map[string]string{
		"bash":            "source " + script,
		"bash-completion": "source " + packageScript + "; source " + script,
	} {
		t.Run(name, func(t *testing.T) {
			u := newTerminalUser(t, terminal.Size{Rows: 30, Columns: 200})
			f := startProcess(t, exec.Command("bash", "--norc", "--noprofile", "-i"), func(cmd *exec.Cmd) {
				u.use(cmd)
				cmd.Env = append(os.Environ(), "INPUTRC=/dev/null", "TERM=dumb", "HISTFILE=", "PS1=ready> ")
			})
			u.enter(start + "\r")
			u.expect("\nready> ")
			u.enter("pallium --logl\t")
			u.expect("--loglevel ")
			u.enter("ERR\t")
			u.expect("ERROR ")
			u.enter("exe\t")
			u.expect("exec ")
			u.enter("--one\t")
			u.expect("--one-shot ")
			u.enter("completed-pro\t")
			u.expect("completed-profile ")
			u.enter("mktem\t") // The command for the session is completed as if pallium was not there.
			u.expect("mktemp ")
			u.enter("\x15") // deletes the line
			u.enter("pallium --loglevel ERROR ex\t--one\tcompleted-pro\thostname\r")
			u.expect("completed-host\r\nready> ") // As long as pallium runs, it gets everything that is typed.
			if name == "bash-completion" {
				// The completion for sudo calls the one for pallium, and root has other profiles.
				u.enter("sudo pallium exec --one\t")
				u.expect("--one-shot ")
				u.enter("\x15")
			}
			u.enter("exit 3\r")
			if status := f.wait(); status != 3 {
				t.Errorf("got the status %d", status)
			}
		})
	}
}
