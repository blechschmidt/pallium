package integration

import (
	"os"
	"testing"

	"github.com/blechschmidt/pallium/test/vm/guard"
)

func TestMain(m *testing.M) {
	if name := os.Getenv(helperEnv); name != "" {
		runHelper(name) // does not return
	}
	guard.Main(m)
}
