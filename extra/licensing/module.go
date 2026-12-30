package licensing

import (
	"regexp"
	"strings"
)

var majorVersion = regexp.MustCompile(`/v[0-9]+$`)

// OfModule returns the name of the license of a Go module, see [License.Name].
func OfModule(path string) string {
	switch {
	case path == "gvisor.dev/gvisor":
		return "gvisor.txt"
	case strings.HasPrefix(path, "golang.org/x/"):
		return "go.txt"
	}
	path = strings.TrimPrefix(majorVersion.ReplaceAllString(path, ""), "github.com/")
	return strings.ReplaceAll(path, "/", "-") + ".txt"
}
