//go:build jssdk

package server

import (
	"path/filepath"
	"testing"
)

func TestJavaScriptSDKUsesLiveDecisionsAcrossOutageAndRevocation(t *testing.T) {
	script := filepath.Join("..", "..", "..", "sdk", "js", "test", "live.mjs")
	for _, runtime := range []string{"node", "bun"} {
		t.Run(runtime, func(t *testing.T) {
			testSDKLiveDecisions(t, runtime, script)
		})
	}
}
