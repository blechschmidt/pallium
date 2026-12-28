package tunnel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/blechschmidt/pallium/internal/dns"
	"github.com/blechschmidt/pallium/internal/hops"
	"github.com/blechschmidt/pallium/internal/netaddr"
	"github.com/blechschmidt/pallium/internal/netns"
	"github.com/blechschmidt/pallium/internal/network"
	"github.com/blechschmidt/pallium/internal/sysutil"
)

const (
	pppd = "pppd"
	// pppOptions contains options for all connections, and the files in pppProviders those for a single one.
	pppOptions   = "/etc/ppp/options"
	pppProviders = "/etc/ppp/peers"
	// pppResolvConf is where pppd stores the DNS servers of the provider, before the network interface gets its address.
	pppResolvConf = "/etc/ppp/resolv.conf"
	// devicePrefix distinguishes the name of a network interface from an option.
	devicePrefix = "nic-"
)

// usualEthernet matches the names that the kernel and systemd give to Ethernet interfaces.
var usualEthernet = regexp.MustCompile(`^(eth|en)[0-9A-Za-z.]*[0-9]`)

// startPPP runs pppd, which builds a PPPoE connection. The set gets its own network interface at the line of the provider, so
// the connection exists in addition to that of the host.
func (c Config) startPPP(ctx context.Context, hop *hops.PPP, cleanup *sysutil.Cleanup) (*Tunnel, error) {
	path, err := sysutil.LookupTool(pppd, c.Programs)
	if err != nil {
		return nil, err
	}
	arguments, err := c.preparePPP(ctx, hop)
	if err != nil {
		return nil, err
	}
	output, file, err := sysutil.NewOutput(c.output())
	if err != nil {
		return nil, err
	}
	defer file.Close()
	program, err := c.startProgram(ctx, pppd, netns.Program{
		Args: append([]string{path, "call", hop.Provider, "nodetach", "defaultroute", "usepeerdns"}, arguments...),
		Env:  os.Environ(),
	}, output, file)
	if err != nil {
		return nil, err
	}
	file.Close() // Otherwise, the output would never end.
	cleanup.Add(program.Close)
	if !c.Quiet {
		output.Limit(explanationLimit) // The user has already seen everything.
	}

	var device network.End
	deadline := time.Now().Add(hop.Timeout)
	err = sysutil.AwaitReady(ctx, program, programInterval, func() (_ bool, err error) {
		if device, err = network.FindPPP(c.Set); err != nil {
			return false, err
		}
		if device.Name != "" {
			// The route is the last step.
			reach, err := device.Reach()
			if err != nil || slices.Contains(reach.Internet, network.IPv4) {
				return true, err
			}
		}
		if time.Now().After(deadline) {
			return false, output.Describe(fmt.Sprintf("pppd has not established the connection within %v", hop.Timeout))
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	output.Release()
	output.Limit(explanationLimit)
	// With IPv6, pppd only sets an address for the connection itself, but none with which programs could reach servers.
	versions := []network.Version{network.IPv4}
	t, err := c.externalTunnel(device.Name, network.Reach{Versions: versions, Internet: versions})
	if err != nil {
		return nil, err
	}
	t.Servers, err = c.serversIn(ctx, pppResolvConf, func(content []byte) Servers {
		return Servers{DNS: slices.Compact(dns.ParseResolvConf(content))} // Some providers send the same one twice.
	}, cleanup)
	if err != nil {
		return nil, err
	}
	c.watch(program, cleanup, nil)
	return t, nil
}

// preparePPP prepares the network and the files in the namespaces for pppd, and returns further arguments for it.
func (c Config) preparePPP(ctx context.Context, hop *hops.PPP) (arguments []string, err error) {
	// The file of the host can contain the servers of another connection.
	files := map[string]netns.File{pppResolvConf: {Mode: 0o644}}
	provider := filepath.Join(pppProviders, hop.Provider)
	var device string
	usesPlugin := false
	for _, path := range []string{pppOptions, provider} {
		content, err := os.ReadFile(path)
		if path == pppOptions && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("cannot read the options for the PPP connection: %w", err)
		}
		options := parsePPPOptions(string(content))
		if adapted, changed := options.adapt(); changed {
			files[path] = netns.File{Content: []byte(adapted), Mode: secretMode} // It can contain a password.
		}
		if path == provider {
			device, usesPlugin = options.device(isEthernet), options.usesPlugin()
		}
	}
	parent := cmp.Or(hop.Device, device)
	if parent == "" {
		return nil, fmt.Errorf("the file %s does not contain the network interface for the connection. Set the property %q", provider, "device")
	}

	if err := c.protectHost(ctx); err != nil {
		return nil, err
	}
	if err := c.Set.ReplaceFiles(ctx, files); err != nil {
		return nil, err
	}
	// pppd looks for the name in the file, even if the profile contains another one.
	own := network.End{Space: c.Set, Name: cmp.Or(device, parent)}
	if err := own.ShareEthernet(network.End{Space: network.Current, Name: parent}); err != nil {
		return nil, err
	}
	if device == "" && usesPlugin { // Another program for PPPoE gets the name in its own arguments.
		arguments = append(arguments, devicePrefix+own.Name)
	}
	return arguments, c.Uplink.Link.YieldRoutes(!c.KillSwitch)
}

// isEthernet says whether the host has an Ethernet interface with the given name.
func isEthernet(name string) bool {
	device, err := net.InterfaceByName(name)
	return err == nil && len(device.HardwareAddr) == 6
}

// pppWord is a word in a file with options for pppd. The place of an option in the file does not matter to pppd, and there can
// be several in a line.
type pppWord struct {
	text       string
	start, end int
	line       int // the number of the line in which the word begins
}

// pppFile is the content of a file with options for pppd.
type pppFile struct {
	content string
	words   []pppWord
}

// parsePPPOptions splits a file into words like pppd. It does not translate escape sequences such as \n, because they can only
// be a part of values that do not matter here.
func parsePPPOptions(content string) pppFile {
	file := pppFile{content: content}
	for i, line := 0, 0; i < len(content); {
		start := i
		switch {
		case isPPPSpace(content[i]):
			i++
		case strings.HasPrefix(content[i:], "\\\n"):
			i += 2
		case content[i] == '#':
			i += strings.IndexByte(content[i:]+"\n", '\n')
		default:
			text, length := readPPPWord(content[i:])
			i += length
			file.words = append(file.words, pppWord{text: text, start: start, end: i, line: line})
		}
		line += strings.Count(content[start:i], "\n")
	}
	return file
}

func isPPPSpace(c byte) bool { return strings.IndexByte(" \t\r\n\v\f", c) >= 0 }

// readPPPWord returns the word at the beginning of a text without its quotation marks and backslashes, and its original length.
func readPPPWord(content string) (string, int) {
	var word strings.Builder
	quote := byte(0) // the character that ends the quotation if there is one
	i := 0
	for ; i < len(content) && (quote != 0 || !isPPPSpace(content[i])); i++ {
		switch c := content[i]; {
		case c == '\\' && i+1 < len(content):
			if i++; content[i] != '\n' { // Otherwise, the word continues in the next line.
				word.WriteByte(content[i])
			}
		case c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		default:
			word.WriteByte(c)
		}
	}
	return word.String(), i
}

// adapt changes the options that do not work in a session. It returns false if there are none.
func (f pppFile) adapt() (string, bool) {
	var result strings.Builder
	end := 0
	for _, word := range f.words {
		// With this option, pppd refuses to set the default route. It is supposed to protect the route of the host. In a
		// session, everything has to use the connection.
		if word.text == "nodefaultroute" || word.text == "-defaultroute" {
			result.WriteString(f.content[end:word.start] + "defaultroute")
			end = word.end
		}
	}
	return result.String() + f.content[end:], end > 0
}

// device returns the network interface in the file, or an empty string. The function says whether an interface exists.
//
// The name is not the value of an option, but stands for itself, so pppd considers every word that is not an option. Usually,
// it is in the same line as the plugin for PPPoE, or in a line of its own. It can also have a prefix. The file can come from
// another computer, or the interface can have got another name, so it does not have to exist.
func (f pppFile) device(exists func(string) bool) string {
	missing := ""
	for i, word := range f.words {
		if name, ok := strings.CutPrefix(word.text, devicePrefix); ok {
			return name
		}
		isFirst, isLast := i == 0 || f.words[i-1].line != word.line, i == len(f.words)-1 || f.words[i+1].line != word.line
		followsPlugin, isAlone := !isFirst && i > 1 && f.loadsPlugin(i-2), isFirst && isLast
		switch {
		case (followsPlugin || isAlone) && exists(word.text):
			return word.text
		case followsPlugin && !strings.Contains(word.text, "pppoe") && netaddr.CheckInterfaceName(word.text) == nil,
			isAlone && usualEthernet.MatchString(word.text):
			missing = word.text // It is not an option of the plugin or of pppd.
		}
	}
	return missing
}

// usesPlugin says whether the plugin for PPPoE builds the connection. The alternative is another program.
func (f pppFile) usesPlugin() bool {
	for i := range f.words {
		if f.loadsPlugin(i) {
			return true
		}
	}
	return false
}

// loadsPlugin says whether the word with the given number is the option for this plugin.
func (f pppFile) loadsPlugin(i int) bool {
	return f.words[i].text == "plugin" && i+1 < len(f.words) && strings.HasSuffix(f.words[i+1].text, "pppoe.so")
}
