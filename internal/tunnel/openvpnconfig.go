package tunnel

import (
	"iter"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
)

// dnsScripts are programs that change the DNS servers of the system. pallium passes the servers on itself.
var dnsScripts = []string{"update-resolv-conf", "update-systemd-resolved"}

// openVPNOption is an option in a configuration file of openvpn.
type openVPNOption struct {
	// words contains the name, without the two dashes of the command line, and the arguments.
	words []string
	// first and last are the numbers of the lines, beginning with 0. The content of another file can be a part of the
	// configuration file. In this case, there is more than one line, and the content is not among the words.
	first, last int
}

// openVPNSetup says how openvpn runs, as far as the configuration depends on it.
type openVPNSetup struct {
	// root says that the program has root privileges on the host.
	root bool
	// hasCredentials says that a username or a password from the profile replaces those in the file.
	hasCredentials bool
}

// adapt disables the options in a configuration file that do not work in a session. It returns false if there are none. The
// numbers of the lines remain the same, because openvpn mentions them in its messages.
func (s openVPNSetup) adapt(content string) (string, bool) {
	lines := strings.SplitAfter(content, "\n")
	changed := false
	for option := range openVPNOptions(lines) {
		if s.permits(option) {
			continue
		}
		changed = true
		for i := option.first; i <= option.last; i++ {
			lines[i] = "# " + lines[i]
		}
	}
	return strings.Join(lines, ""), changed
}

// permits says whether an option can remain in the configuration file.
func (s openVPNSetup) permits(option openVPNOption) bool {
	if name := option.words[0]; strings.HasPrefix(name, "management") && !strings.HasPrefix(name, "management-external-") {
		return false // pallium controls the program itself. It explains why the two exceptions do not work.
	}
	switch option.words[0] {
	case "daemon": // pallium could not notice the end of the program.
		return false
	case "user", "group": // Without root privileges, no other users exist in the namespaces.
		return s.root
	case "auth-user-pass":
		return !s.hasCredentials
	case "up", "down":
		if len(option.words) < 2 {
			return true
		}
		command := splitOpenVPNLine(option.words[1])
		return len(command) == 0 || !slices.Contains(dnsScripts, filepath.Base(command[0]))
	}
	return true
}

// permitsUpScript says whether openvpn can execute another script than those in a configuration file when it has created the
// network interface. It would end if this failed.
func permitsUpScript(content string) bool {
	for option := range openVPNOptions(strings.SplitAfter(content, "\n")) {
		switch option.words[0] {
		case "up": // There can only be one.
			return false
		case "chroot": // It would not find the program.
			return false
		case "config": // The other file can contain any of these options.
			return false
		case "script-security":
			if len(option.words) > 1 && (option.words[1] == "0" || option.words[1] == "1") {
				return false
			}
		}
	}
	return true
}

// requiresUDP says whether a configuration file does not contain any connection over TCP.
func requiresUDP(content string) bool {
	for option := range openVPNOptions(strings.SplitAfter(content, "\n")) {
		protocol := 0
		switch option.words[0] {
		case "config": // The protocol can be in another file.
			return false
		case "proto":
			protocol = 1
		case "remote":
			protocol = 3
		}
		if protocol > 0 && len(option.words) > protocol && strings.HasPrefix(option.words[protocol], "tcp") {
			return false
		}
	}
	return true
}

// openVPNServers returns the addresses of the servers in a configuration file, as far as they are not names.
func openVPNServers(content string) []netip.Prefix {
	var servers []netip.Prefix
	for option := range openVPNOptions(strings.SplitAfter(content, "\n")) {
		if option.words[0] == "remote" && len(option.words) > 1 {
			if address, err := netip.ParseAddr(option.words[1]); err == nil {
				servers = append(servers, netip.PrefixFrom(address, address.BitLen()))
			}
		}
	}
	return servers
}

// openVPNOptions returns the options in the lines of a configuration file, including those that only apply to one of several
// connections.
func openVPNOptions(lines []string) iter.Seq[openVPNOption] {
	return func(yield func(openVPNOption) bool) {
		for i := 0; i < len(lines); i++ {
			line := lines[i]
			if i == 0 {
				line = strings.TrimPrefix(line, "\uFEFF")
			}
			option := openVPNOption{splitOpenVPNLine(line), i, i}
			if len(option.words) == 0 {
				continue
			}
			tag, isStart := strings.CutPrefix(option.words[0], "<")
			tag, isTag := strings.CutSuffix(tag, ">")
			switch {
			case len(option.words) == 1 && isStart && isTag:
				if tag == "connection" || strings.HasPrefix(tag, "/") {
					continue // The options of a connection follow or precede.
				}
				option.words[0] = tag
				isEnd := func(line string) bool { return strings.HasPrefix(strings.TrimLeft(line, " \t\r\n\v\f"), "</"+tag+">") }
				if length := slices.IndexFunc(lines[i:], isEnd); length >= 0 {
					i += length
				} else {
					i = len(lines) - 1 // openvpn does not accept this file.
				}
				option.last = i
			case len(option.words[0]) > 2:
				option.words[0] = strings.TrimPrefix(option.words[0], "--")
			}
			if !yield(option) {
				return
			}
		}
	}
}

// splitOpenVPNLine splits a line or a command into words like openvpn. If openvpn does not accept it, the result is empty.
func splitOpenVPNLine(line string) []string {
	var words []string
	var word []byte
	const noWord, noQuote = 0, 1 // Other values of quote are the character that ends the word.
	quote, escaped := byte(noWord), false
	for _, c := range []byte(line + "\x00") {
		if c == '\\' && !escaped && quote != '\'' {
			escaped = true
			continue
		}
		isSpace := strings.IndexByte(" \t\r\n\v\f\x00", c) >= 0
		added := false
		switch {
		case quote == noWord && isSpace:
		case quote == noWord && (c == '#' || c == ';'):
			return words
		case quote == noWord && !escaped && (c == '"' || c == '\''):
			quote = c
		case quote == noWord:
			quote, added = noQuote, true
		case quote == noQuote && isSpace && !escaped, c == quote && !escaped:
			words, word, quote = append(words, string(word)), nil, noWord
		default:
			added = true
		}
		if added && c != 0 {
			if escaped && c != '\\' && c != '"' && !isSpace {
				return nil
			}
			word = append(word, c)
		}
		escaped = false
	}
	if quote != noWord {
		return nil
	}
	return words
}
