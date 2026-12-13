package route

import (
	"strings"

	"github.com/danielgtaylor/huma/v2"
)

// SingleIfMatch preserves the difference between absent and empty headers.
// A repeated header must never be interpreted as the first valid version.
func SingleIfMatch(ctx huma.Context, header string) *string {
	var count int
	ctx.EachHeader(func(name, _ string) {
		if strings.EqualFold(name, "If-Match") {
			count++
		}
	})
	if count == 0 {
		return nil
	}
	if count > 1 {
		header = ""
	}
	return &header
}
