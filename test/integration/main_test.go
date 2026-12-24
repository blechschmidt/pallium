package integration

import (
	"os"
	"testing"

	"github.com/blechschmidt/pallium/internal/reexec"
	"github.com/blechschmidt/pallium/test/vm/guard"
)

func TestMain(m *testing.M) {
	reexec.Init() // does not return if a test has started this program in another role
	if name := os.Getenv(helperEnv); name != "" {
		runHelper(name) // does not return
	}
	guard.Main(m)
}
