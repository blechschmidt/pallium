package cli

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// parsed contains the arguments of the command in the tests.
type parsed struct {
	Quiet, Root      bool
	Session          int
	File, Level, One string
	Two              string
	Rest             []string
}

func testSyntax(p *parsed) *syntax {
	return &syntax{
		name: "test run", description: "Run something.",
		options: []option{
			flag("", "quiet", "Do not output anything.", &p.Quiet),
			flag("r", "root", "Run as root.", &p.Root),
			number("s", "session", "INDEX", "The index.", &p.Session),
			text("pid-file", "FILE", "Write to a file.", &p.File),
			{long: "level", value: "LEVEL", choices: []string{"LOW", "HIGH"}, help: "The level.", set: func(value string) error {
				p.Level = value
				return nil
			}},
		},
		arguments: []argument{{placeholder: "<one>", help: "The first argument.", target: &p.One}, {placeholder: "<two>", help: "The second one.", target: &p.Two}},
	}
}

func TestParseArgs(t *testing.T) {
	for _, test := range []struct {
		name string
		args string // separated by spaces, with _ in place of a space in an argument and '' for an empty one
		want parsed
		err  string
	}{
		{name: "arguments", args: "a b", want: parsed{One: "a", Two: "b"}},
		{name: "options first", args: "--quiet -r a b", want: parsed{Quiet: true, Root: true, One: "a", Two: "b"}},
		{name: "options last", args: "a b --quiet -r", want: parsed{Quiet: true, Root: true, One: "a", Two: "b"}},
		{name: "options between", args: "a --session 1 b", want: parsed{Session: 1, One: "a", Two: "b"}},
		{name: "value after equals sign", args: "--session=1 --pid-file=x=y a b", want: parsed{Session: 1, File: "x=y", One: "a", Two: "b"}},
		{name: "empty value", args: "--pid-file= a b", want: parsed{One: "a", Two: "b"}},
		{name: "short option", args: "-s 1 a b", want: parsed{Session: 1, One: "a", Two: "b"}},
		{name: "attached value", args: "-s1 a b", want: parsed{Session: 1, One: "a", Two: "b"}},
		{name: "attached value after equals sign", args: "-s=1 a b", want: parsed{Session: 1, One: "a", Two: "b"}},
		{name: "attached negative value", args: "-s-1 a b", want: parsed{Session: -1, One: "a", Two: "b"}},
		{name: "combined", args: "-rs1 a b", want: parsed{Root: true, Session: 1, One: "a", Two: "b"}},
		{name: "combined with separate value", args: "-rs 1 a b", want: parsed{Root: true, Session: 1, One: "a", Two: "b"}},
		{name: "combined with equals sign", args: "-rs=1 a b", want: parsed{Root: true, Session: 1, One: "a", Two: "b"}},
		{name: "abbreviations", args: "--q --ses 1 --pid=x a b", want: parsed{Quiet: true, Session: 1, File: "x", One: "a", Two: "b"}},
		{name: "last value counts", args: "-s1 --session 2 a b", want: parsed{Session: 2, One: "a", Two: "b"}},
		{name: "negative number as value", args: "--session -2 a b", want: parsed{Session: -2, One: "a", Two: "b"}},
		{name: "arguments that look like options", args: "- -5", want: parsed{One: "-", Two: "-5"}},
		{name: "argument with space", args: "-x_y --a_b", want: parsed{One: "-x y", Two: "--a b"}},
		{name: "empty argument", args: "'' b", want: parsed{Two: "b"}},
		{name: "double dash", args: "-r -- -s --quiet", want: parsed{Root: true, One: "-s", Two: "--quiet"}},
		{name: "second double dash", args: "-- a --", want: parsed{One: "a", Two: "--"}},
		{name: "choice", args: "--level HIGH a b", want: parsed{Level: "HIGH", One: "a", Two: "b"}},

		{name: "missing arguments", args: "", err: "the following arguments are required: <one>, <two>"},
		{name: "missing argument", args: "a --quiet", err: "the following arguments are required: <two>"},
		{name: "too many arguments", args: "a b c d", err: "unrecognized arguments: c d"},
		{name: "unknown options", args: "a b --other -x", err: "unrecognized arguments: --other -x"},
		{name: "unknown combined option", args: "-rx a b", err: "unrecognized arguments: -x"},
		{name: "ambiguous", args: "--= a b", err: "ambiguous option: --= could match --help, --quiet, --root, --session, --pid-file, --level"},
		{name: "missing value", args: "a b --session", err: "argument -s/--session: expected one argument"},
		{name: "option as value", args: "--pid-file --quiet a b", err: "argument --pid-file: expected one argument"},
		{name: "double dash as value", args: "a --pid-file -- b", err: "argument --pid-file: expected one argument"},
		{name: "superfluous value", args: "--quiet=1 a b", err: "argument --quiet: ignored explicit argument '1'"},
		{name: "superfluous value of short option", args: "-r=1 a b", err: "argument -r/--root: ignored explicit argument '1'"},
		{name: "no number", args: "-s x a b", err: "argument -s/--session: invalid number: 'x'"},
		{name: "invalid choice", args: "--level low a b", err: "argument --level: invalid choice: 'low' (choose from LOW, HIGH)"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var got parsed
			err := testSyntax(&got).parse(splitArgs(test.args))
			if test.err != "" {
				usage, ok := errors.AsType[*usageError](err)
				if !ok || usage.message != test.err {
					t.Fatalf("error: %v, want %q", err, test.err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %+v (error: %v), want %+v", got, err, test.want)
			}
		})
	}
}

func splitArgs(line string) []string {
	args := strings.Fields(line)
	for i, arg := range args {
		args[i] = strings.ReplaceAll(strings.ReplaceAll(arg, "''", ""), "_", " ")
	}
	return args
}

// TestParseRest checks that the arguments of another program are not interpreted.
func TestParseRest(t *testing.T) {
	for _, test := range []struct {
		args string
		raw  bool
		rest []string
		root bool
		err  string
	}{
		{args: "p"},
		{args: "p echo a", rest: []string{"echo", "a"}},
		{args: "-r p echo -r --quiet --other", root: true, rest: []string{"echo", "-r", "--quiet", "--other"}},
		{args: "p -r echo", rest: []string{"-r", "echo"}},
		{args: "p -- echo -- a", rest: []string{"echo", "--", "a"}},
		{args: "p -- -- echo", rest: []string{"--", "echo"}},
		{args: "p echo -- a", rest: []string{"echo", "--", "a"}},
		{args: "-- p -- echo", rest: []string{"--", "echo"}},
		{args: "p -- echo", raw: true, rest: []string{"--", "echo"}},
		{args: "p -h", rest: []string{"-h"}},
		{args: "", err: "the following arguments are required: <profile>"},
	} {
		t.Run(fmt.Sprintf("%s/raw=%t", test.args, test.raw), func(t *testing.T) {
			var profile string
			var root bool
			var following []string
			s := &syntax{
				name: "test", options: []option{flag("r", "root", "", &root)},
				arguments: []argument{{placeholder: "<profile>", target: &profile}},
				rest:      &rest{placeholder: "...", raw: test.raw, target: &following},
			}
			err := s.parse(splitArgs(test.args))
			if usage, ok := errors.AsType[*usageError](err); ok && usage.message == test.err {
				return
			}
			if err != nil || test.err != "" {
				t.Fatalf("error: %v, want %q", err, test.err)
			}
			if profile != "p" || root != test.root || !reflect.DeepEqual(append([]string(nil), following...), test.rest) {
				t.Errorf("got the profile %q, root=%t and %q, want root=%t and %q", profile, root, following, test.root, test.rest)
			}
		})
	}
}

func TestHelp(t *testing.T) {
	const want = `usage: test run [-h] [--quiet] [-r] [-s INDEX] [--pid-file FILE] [--level {LOW,HIGH}] <one> <two>

Run something.

arguments:
  <one>                 The first argument.
  <two>                 The second one.

options:
  -h, --help            Show this help and exit.
  --quiet               Do not output anything.
  -r, --root            Run as root.
  -s, --session INDEX   The index.
  --pid-file FILE       Write to a file.
  --level {LOW,HIGH}    The level.
`
	for _, args := range []string{"-h", "--help", "a --he", "-rh", "-s x"} {
		err := testSyntax(new(parsed)).parse(splitArgs(args))
		help, ok := errors.AsType[*helpRequest](err)
		if args == "-s x" { // The mistake comes first.
			if ok {
				t.Errorf("%s: got the help", args)
			}
			continue
		}
		if !ok {
			t.Errorf("%s: got the error %v instead of the help", args, err)
		} else if got := help.syntax.help(); got != want {
			t.Errorf("%s: got\n%s\nwant\n%s", args, got, want)
		}
	}

	if got, want := testSyntax(new(parsed)).errorf("some mistake").Error(), "<one> <two>\ntest run: error: some mistake"; !strings.HasSuffix(got, want) {
		t.Errorf("got the error %q, want the end %q", got, want)
	}

	// No line of the real help is too long, and no explanation is missing.
	for _, s := range allSyntaxes() {
		for line := range strings.Lines(s.help()) {
			if len(line) > lineWidth+1 {
				t.Errorf("%s: line with %d characters: %s", s.name, len(line), line)
			}
		}
		for _, o := range s.options {
			if o.help == "" {
				t.Errorf("%s: no help for --%s", s.name, o.long)
			}
		}
		for _, a := range s.arguments {
			if a.help == "" {
				t.Errorf("%s: no help for %s", s.name, a.placeholder)
			}
		}
	}
}

// allSyntaxes returns the syntax of pallium and those of all commands.
func allSyntaxes() []*syntax {
	all := []*syntax{mainSyntax(nil, nil, nil)}
	for _, c := range commands() {
		all = append(all, c.syntax())
	}
	return all
}
