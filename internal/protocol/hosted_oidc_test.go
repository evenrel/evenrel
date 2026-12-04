package protocol

import "testing"

func TestHostedPageAcceptNegotiation(t *testing.T) {
	tests := []struct {
		name   string
		accept []string
		html   bool
	}{
		{name: "default"},
		{name: "wildcard", accept: []string{"*/*"}},
		{name: "browser", accept: []string{"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}, html: true},
		{name: "html preferred", accept: []string{"application/json;q=0.5", "text/html"}, html: true},
		{name: "json preferred", accept: []string{"application/json", "text/html;q=0.5"}},
		{name: "json tie", accept: []string{"text/html,application/json"}},
		{name: "html disabled", accept: []string{"text/html;q=0,*/*"}},
		{name: "invalid quality", accept: []string{"text/html;q=NaN"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := acceptsHostedPage(tt.accept); got != tt.html {
				t.Fatalf("acceptsHostedPage(%v) = %v, want %v", tt.accept, got, tt.html)
			}
		})
	}
}
