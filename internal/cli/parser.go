package cli

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The syntax of the command line is that of the Python module argparse, on which the former version of pallium was based:
//
//   - Options and other arguments can have any order, except for the command of "pallium exec".
//   - The value of an option can follow as the next argument, after "=", or directly after the letter of a short option.
//     Short options without a value can be combined.
//   - Long options can be shortened as long as they are unambiguous.
//   - If an option is repeated, the last value counts.
//   - After "--", there are no more options. A single "-", negative numbers and texts with a space are no options either.

// syntax describes the arguments of pallium or of one of its commands.
type syntax struct {
	// name is what the user types in front of these arguments, such as "pallium run".
	name string
	// description is the first part of the help.
	description string
	options     []option
	arguments   []argument
	// rest gets everything after the last of the arguments without any interpretation. It is nil if nothing can follow.
	rest *rest
}

// option is an optional argument with a name.
type option struct {
	short string // a single letter, or nothing
	long  string
	help  string
	// value is the placeholder for the value in the help. If it is empty, the option has no value.
	value string
	// choices contains all possible values. If it is empty, there are more.
	choices []string
	// set stores the value, or an empty string if the option has none.
	set func(value string) error
}

// argument is an argument without a name. Its position determines its meaning.
type argument struct {
	// placeholder stands for the argument in the help.
	placeholder string
	help        string
	// choices explains the possible values, if there is only a limited number.
	choices  []choice
	optional bool
	target   *string
}

type choice struct{ name, help string }

type rest struct {
	placeholder string
	// raw keeps a "--" at the beginning. Otherwise, it only marks the end of the options of pallium.
	raw    bool
	target *[]string
}

// flag returns an option without a value.
func flag(short, long, help string, target *bool) option {
	return option{short: short, long: long, help: help, set: func(string) error {
		*target = true
		return nil
	}}
}

// text returns an option whose value can be any text.
func text(long, value, help string, target *string) option {
	return option{long: long, value: value, help: help, set: func(value string) error {
		*target = value
		return nil
	}}
}

// number returns an option whose value is a whole number.
func number(short, long, value, help string, target *int) option {
	return option{short: short, long: long, value: value, help: help, set: func(value string) (err error) {
		if *target, err = strconv.Atoi(strings.TrimSpace(value)); err != nil {
			return fmt.Errorf("invalid number: '%s'", value)
		}
		return nil
	}}
}

// names returns the option in the format -s/--session.
func (o option) names() string {
	if o.short == "" {
		return "--" + o.long
	}
	return "-" + o.short + "/--" + o.long
}

// usageError is a mistake in the arguments.
type usageError struct {
	syntax  *syntax
	message string
}

func (e *usageError) Error() string {
	return fmt.Sprintf("%s\n%s: error: %s", e.syntax.usage(), e.syntax.name, e.message)
}

func (s *syntax) errorf(format string, args ...any) error {
	return &usageError{s, fmt.Sprintf(format, args...)}
}

// helpRequest is returned in place of an error if the user wants to see the help.
type helpRequest struct{ syntax *syntax }

func (h *helpRequest) Error() string { return h.syntax.help() }

// allOptions returns the options, including the one for the help.
func (s *syntax) allOptions() []option {
	help := option{short: "h", long: "help", help: "Show this help and exit.", set: func(string) error { return &helpRequest{s} }}
	return append([]option{help}, s.options...)
}

// parse interprets the arguments and stores their values. It returns a [*usageError] or a [*helpRequest] if it cannot do
// that.
func (s *syntax) parse(args []string) error {
	var unknown []string
	arguments := s.arguments
	literal := false // Whether there has been a "--"
	for i := 0; i < len(args); i++ {
		if args[i] == "--" && !literal {
			literal = true
			continue
		}
		var given *givenOption
		if !literal {
			var err error
			if given, err = s.interpret(args[i]); err != nil {
				return err
			}
		}
		switch {
		case given == nil && len(arguments) == 0:
			unknown = append(unknown, args[i])
		case given == nil:
			if choices := arguments[0].choices; len(choices) > 0 && !slices.ContainsFunc(choices, func(c choice) bool { return c.name == args[i] }) {
				return s.errorf("argument %s: invalid choice: '%s' (choose from %s)", arguments[0].placeholder, args[i], strings.Join(choiceNames(choices), ", "))
			}
			*arguments[0].target = args[i]
			arguments = arguments[1:]
			if len(arguments) == 0 && s.rest != nil {
				following := args[i+1:]
				if !s.rest.raw && !literal && len(following) > 0 && following[0] == "--" {
					following = following[1:]
				}
				*s.rest.target = following
				i = len(args)
			}
		case given.option == nil:
			unknown = append(unknown, args[i])
		default:
			used, err := s.apply(given, args[i+1:])
			if err != nil {
				return err
			}
			i += used
		}
	}
	var missing []string
	for _, argument := range arguments {
		if !argument.optional {
			missing = append(missing, argument.placeholder)
		}
	}
	if len(missing) > 0 {
		return s.errorf("the following arguments are required: %s", strings.Join(missing, ", "))
	}
	if len(unknown) > 0 {
		return s.errorf("unrecognized arguments: %s", strings.Join(unknown, " "))
	}
	return nil
}

func choiceNames(choices []choice) []string {
	names := make([]string, len(choices))
	for i, c := range choices {
		names[i] = c.name
	}
	return names
}

// givenOption is an argument that has the form of an option.
type givenOption struct {
	option *option // nil if there is no such option
	// attached is the rest of the argument, which can be the value or further short options.
	attached string
	// separator is what is between the option and the rest: "=" or nothing. hasAttached says whether there is a rest, which
	// can be empty after "=".
	separator   string
	hasAttached bool
}

// negativeNumber matches everything that starts like a negative number. There are no options with such names.
var negativeNumber = regexp.MustCompile(`^-\.?\d`)

// interpret returns nil if the argument is not an option.
func (s *syntax) interpret(arg string) (*givenOption, error) {
	if len(arg) < 2 || arg[0] != '-' {
		return nil, nil
	}
	name, value, hasValue := strings.Cut(arg, "=")
	given := &givenOption{attached: value, hasAttached: hasValue}
	if hasValue {
		given.separator = "="
	}
	options := s.allOptions()
	if long, ok := strings.CutPrefix(name, "--"); ok {
		var candidates []option
		for _, o := range options {
			if o.long == long {
				given.option = &o
				return given, nil
			}
			if strings.HasPrefix(o.long, long) {
				candidates = append(candidates, o)
			}
		}
		if len(candidates) > 1 {
			names := make([]string, len(candidates))
			for i, candidate := range candidates {
				names[i] = "--" + candidate.long
			}
			return nil, s.errorf("ambiguous option: %s could match %s", arg, strings.Join(names, ", "))
		}
		if len(candidates) == 1 {
			given.option = &candidates[0]
			return given, nil
		}
	} else if o := findShort(options, arg[1:2]); o != nil {
		if len(name) == 2 { // -s or -s=1
			given.option = o
			return given, nil
		}
		return &givenOption{option: o, attached: arg[2:], hasAttached: true}, nil
	}
	if negativeNumber.MatchString(arg) || strings.Contains(arg, " ") {
		return nil, nil
	}
	return &givenOption{}, nil
}

func findShort(options []option, letter string) *option {
	i := slices.IndexFunc(options, func(o option) bool { return o.short == letter })
	if i < 0 {
		return nil
	}
	return &options[i]
}

// apply stores the value of an option and returns how many of the following arguments belong to it. An argument can
// contain several short options.
func (s *syntax) apply(given *givenOption, following []string) (used int, err error) {
	for {
		o := given.option
		switch {
		case o.value != "" && given.hasAttached:
			return 0, s.set(o, given.attached)
		case o.value != "":
			if len(following) == 0 || following[0] == "--" {
				return 0, s.errorf("argument %s: expected one argument", o.names())
			}
			if next, err := s.interpret(following[0]); err != nil {
				return 0, err
			} else if next != nil {
				return 0, s.errorf("argument %s: expected one argument", o.names())
			}
			return 1, s.set(o, following[0])
		case !given.hasAttached:
			return 0, s.set(o, "")
		case given.separator != "" || o.short == "" || strings.HasPrefix(given.attached, "-"):
			return 0, s.errorf("argument %s: ignored explicit argument '%s'", o.names(), given.attached)
		}
		// Further short options
		if err := s.set(o, ""); err != nil {
			return 0, err
		}
		letters := given.attached
		next := findShort(s.allOptions(), letters[:1])
		if next == nil {
			return 0, s.errorf("unrecognized arguments: -%s", letters)
		}
		given = &givenOption{option: next, attached: letters[1:], hasAttached: len(letters) > 1}
		if value, ok := strings.CutPrefix(given.attached, "="); ok {
			given.attached, given.separator = value, "="
		}
	}
}

func (s *syntax) set(o *option, value string) error {
	if len(o.choices) > 0 && !slices.Contains(o.choices, value) {
		return s.errorf("argument %s: invalid choice: '%s' (choose from %s)", o.names(), value, strings.Join(o.choices, ", "))
	}
	err := o.set(value)
	if err == nil {
		return nil
	}
	if help, ok := errors.AsType[*helpRequest](err); ok {
		return help
	}
	return s.errorf("argument %s: %v", o.names(), err)
}

const (
	// lineWidth is the maximum length of a line in the help.
	lineWidth = 100
	// helpColumn is where the explanations of the arguments start.
	helpColumn = 24
)

// usage returns a short summary of the arguments.
func (s *syntax) usage() string {
	var words []string
	for _, o := range s.allOptions() {
		name := "--" + o.long
		if o.short != "" {
			name = "-" + o.short
		}
		if o.value != "" {
			name += " " + o.placeholder()
		}
		words = append(words, "["+name+"]")
	}
	for _, a := range s.arguments {
		words = append(words, a.placeholder)
	}
	if s.rest != nil {
		words = append(words, s.rest.placeholder)
	}
	start := "usage: " + s.name
	return start + wrap(words, len(start), len(start))
}

// placeholder returns what stands for the value in the help.
func (o option) placeholder() string {
	if len(o.choices) > 0 {
		return "{" + strings.Join(o.choices, ",") + "}"
	}
	return o.value
}

// help returns the whole explanation of the arguments.
func (s *syntax) help() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n%s\n", s.usage(), s.description)
	if len(s.arguments) > 0 {
		b.WriteString("\narguments:\n")
		for _, a := range s.arguments {
			explain(&b, a.placeholder, a.help)
			for _, c := range a.choices {
				explain(&b, "  "+c.name, c.help)
			}
		}
	}
	b.WriteString("\noptions:\n")
	for _, o := range s.allOptions() {
		names := "--" + o.long
		if o.short != "" {
			names = "-" + o.short + ", " + names
		}
		if o.value != "" {
			names += " " + o.placeholder()
		}
		explain(&b, names, o.help)
	}
	return b.String()
}

// explain adds a line for an argument, or two if the argument is long.
func explain(b *strings.Builder, name, help string) {
	line := "  " + name
	if len(line) >= helpColumn {
		fmt.Fprintln(b, line)
		line = ""
	}
	fmt.Fprintf(b, "%-*s%s\n", helpColumn, line, strings.TrimSpace(wrap(strings.Fields(help), helpColumn, helpColumn)))
}

// wrap writes the words with spaces in front of them, after a text with the given length. It starts a new line, with the
// given indentation, when a line would become too long.
func wrap(words []string, length, indentation int) string {
	var b strings.Builder
	for _, word := range words {
		if length+1+len(word) > lineWidth {
			b.WriteString("\n" + strings.Repeat(" ", indentation))
			length = indentation
		}
		b.WriteString(" " + word)
		length += 1 + len(word)
	}
	return b.String()
}
