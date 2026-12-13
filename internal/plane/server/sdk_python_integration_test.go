//go:build pysdk

package server

import (
	"path/filepath"
	"testing"
)

func TestPythonSDKUsesLiveDecisionsAcrossOutageAndRevocation(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "sdk", "python")
	for _, mode := range []string{"sync", "async"} {
		t.Run(mode, func(t *testing.T) {
			testSDKLiveDecisions(t, "uv", "run", "--locked", "--project", dir, "python", filepath.Join(dir, "tests", "live.py"), mode)
		})
	}
}
