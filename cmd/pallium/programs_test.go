package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// programUses contains the places that may start other programs or look for them, and the reasons. pallium does itself
// what the kernel or a Go library offers, instead of using tools such as ip, nft, iptables, unshare, nsenter, mount or
// sysctl. A new place is only fine for an application that has no such replacement, for example OpenVPN. See "External
// programs" in doc/architecture.md.
var programUses = map[string]string{
	"internal/cli/debug.go: sysutil.LookupTool":        "shows whether the optional programs exist",
	"internal/gui/nested.go: exec.Command":             "starts the client of Xpra, only if a profile asks for a nested X server",
	"internal/gui/nested.go: sysutil.LookupTool":       "looks for xpra, only if a profile asks for a nested X server",
	"internal/gvisor/gvisor.go: sysutil.LookupTool":    "looks for runsc, only if a profile asks for gVisor",
	"internal/netns/launch.go: syscall.Exec":           "becomes what the user wants to run, after it has disabled user namespaces",
	"internal/netns/server.go: syscall.ForkExec":       "starts what the user wants to run in a session, and runsc if this is to happen on gVisor",
	"internal/reexec/reexec.go: exec.CommandContext":   "starts pallium itself in another role",
	"internal/slirp/tool.go: exec.Command":             "starts slirpnetstack or slirp4netns, only if a profile asks for it",
	"internal/slirp/tool.go: sysutil.LookupTool":       "looks for slirpnetstack or slirp4netns, only if a profile asks for it",
	"internal/sysutil/tool.go: exec.LookPath":          "implements LookupTool",
	"internal/tunnel/openvpn.go: sysutil.LookupTool":   "looks for openvpn, only if a profile asks for it",
	"internal/tunnel/ppp.go: sysutil.LookupTool":       "looks for pppd, only if a profile asks for it",
	"internal/tunnel/ssh.go: sysutil.LookupTool":       "looks for ssh, only if a profile asks for it",
	"internal/tunnel/tor.go: sysutil.LookupTool":       "looks for tor, only if a profile asks for it",
	"internal/tunnel/tun2socks.go: exec.Command":       "starts tun2socks, only if a profile or the global configuration asks for it",
	"internal/tunnel/tun2socks.go: sysutil.LookupTool": "looks for tun2socks, only if a profile or the global configuration asks for it",
}

// programFunctions contains everything that starts other programs or looks for them, by package.
var programFunctions = map[string][]string{
	"os":                    {"StartProcess"},
	"os/exec":               {"Cmd", "Command", "CommandContext", "LookPath"},
	"syscall":               {"Exec", "ForkExec", "StartProcess", "SYS_EXECVE", "SYS_EXECVEAT"},
	"golang.org/x/sys/unix": {"Exec", "SYS_EXECVE", "SYS_EXECVEAT"},
	"github.com/blechschmidt/pallium/internal/sysutil": {"LookupTool"},
}

func TestExternalPrograms(t *testing.T) {
	used := make(map[string]bool)
	for _, directory := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join("../..", directory), func(name string, entry fs.DirEntry, err error) error {
			if err != nil || filepath.Ext(name) != ".go" || strings.HasSuffix(name, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
			if err != nil {
				return err
			}
			for _, function := range findProgramFunctions(file) {
				place := strings.TrimPrefix(filepath.ToSlash(name), "../../") + ": " + function
				if used[place] = true; programUses[place] == "" {
					t.Errorf("%s is new. Use a system call or a Go library instead of another program if there is one.", place)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for place := range programUses {
		if !used[place] {
			t.Errorf("%s does not exist any more", place)
		}
	}
}

// findProgramFunctions returns the functions that a file uses to start other programs or to look for them.
func findProgramFunctions(file *ast.File) []string {
	packages := make(map[string]string) // from the names in this file to the paths
	for _, spec := range file.Imports {
		importPath, _ := strconv.Unquote(spec.Path.Value)
		name := path.Base(importPath)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		packages[name] = importPath
	}
	var functions []string
	find := func(node ast.Node) (string, bool) {
		selector, ok := node.(*ast.SelectorExpr)
		if !ok {
			return "", false
		}
		name, ok := selector.X.(*ast.Ident)
		if !ok || !slices.Contains(programFunctions[packages[name.Name]], selector.Sel.Name) {
			return "", false
		}
		return path.Base(packages[name.Name]) + "." + selector.Sel.Name, true
	}
	ast.Inspect(file, func(node ast.Node) bool {
		if pointer, ok := node.(*ast.StarExpr); ok {
			if name, _ := find(pointer.X); name == "exec.Cmd" {
				return false // The type *exec.Cmd is fine, for example for a parameter, but not creating one without exec.Command.
			}
		}
		if name, ok := find(node); ok {
			functions = append(functions, name)
		}
		return true
	})
	return functions
}

// TestDependencies makes sure that no other module starts programs.
func TestDependencies(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the Go toolchain is not available")
	}
	const format = `{{with .Module}}{{if not .Main}}{{$.ImportPath}} {{join $.Imports " "}}{{end}}{{end}}`
	cmd := exec.Command("go", "list", "-deps", "-f", format, ".")
	cmd.Stderr = t.Output()
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	packages := 0
	for line := range strings.Lines(string(out)) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		packages++
		if slices.Contains(fields[1:], "os/exec") {
			t.Errorf("the package %s can start other programs", fields[0])
		}
	}
	if packages == 0 {
		t.Error("there are no dependencies")
	}
}
