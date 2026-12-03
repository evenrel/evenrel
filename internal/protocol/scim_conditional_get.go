package protocol

import (
	"net/http"
	"strconv"
	"strings"
)

// Called only after the directory token and resource have passed the normal read checks.
func scimNotModified(w http.ResponseWriter, r *http.Request, version int64) bool {
	fields := r.Header.Values("If-None-Match")
	if len(fields) == 0 {
		return false
	}
	opaque := strconv.FormatInt(version, 10)
	if !matchesSCIMETag(strings.Join(fields, ","), opaque) {
		return false
	}
	w.Header().Set("ETag", `W/"`+opaque+`"`)
	w.WriteHeader(http.StatusNotModified)
	return true
}

// If-None-Match uses weak comparison. Commas inside an opaque tag are data.
func matchesSCIMETag(field, opaque string) bool {
	field = strings.Trim(field, " \t")
	if field == "*" {
		return true
	}
	matched := false
	for field != "" {
		if field[0] == ',' {
			field = strings.TrimLeft(field[1:], " \t")
			continue
		}
		quoted, ok := strings.CutPrefix(strings.TrimPrefix(field, "W/"), `"`)
		if !ok {
			return false
		}
		tag, rest, ok := strings.Cut(quoted, `"`)
		if !ok || strings.IndexFunc(tag, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 {
			return false
		}
		matched = matched || tag == opaque
		field = strings.TrimLeft(rest, " \t")
		if field != "" && field[0] != ',' {
			return false
		}
	}
	return matched
}
