package protocol

import (
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/evenrel/evenrel/web"
)

func acceptsHostedPage(header []string) bool {
	var htmlQuality, jsonQuality float64
	for _, line := range header {
		for entry := range strings.SplitSeq(line, ",") {
			media, params, err := mime.ParseMediaType(entry)
			if err != nil {
				continue
			}
			quality := 1.0
			if q, ok := params["q"]; ok {
				quality, _ = strconv.ParseFloat(q, 64)
			}
			if !(quality > 0 && quality <= 1) {
				continue
			}
			switch media {
			case "text/html":
				htmlQuality = max(htmlQuality, quality)
			case "application/json":
				jsonQuality = max(jsonQuality, quality)
			}
		}
	}
	return htmlQuality > jsonQuality
}

func serveHostedPage(w http.ResponseWriter, formAction string) bool {
	if len(web.Index) == 0 {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action "+formAction)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(web.Index)
	return true
}

func (h HTTP) hostedUpstream(w http.ResponseWriter, r *http.Request) {
	if h.HostedOrigin == "" || !serveHostedPage(w, "'none'") {
		http.NotFound(w, r)
	}
}

func (h HTTP) hostedAsset(w http.ResponseWriter, r *http.Request) {
	if h.HostedOrigin == "" || len(web.Index) == 0 {
		http.NotFound(w, r)
		return
	}
	web.Assets.ServeHTTP(w, r)
}
