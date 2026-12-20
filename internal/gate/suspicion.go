package gate

import (
	"net/http"
	"strings"
	"time"
)

// Chrome ships a new major version about every four weeks; chromeAnchor is a
// known stable release to count from.
var chromeAnchor = struct {
	major    int
	released time.Time
}{138, time.Date(2025, 6, 24, 0, 0, 0, 0, time.UTC)}

const (
	chromeCadence = 28 * 24 * time.Hour
	// chromeOutdated is how many majors behind the estimated current release
	// a Chrome user agent may be before it counts as outdated, about nine
	// months. Old operating systems pin Chrome to older majors, so the signal
	// only raises the price.
	chromeOutdated = 10
)

// currentChrome estimates the newest stable Chrome major at now.
func currentChrome(now time.Time) int {
	return chromeAnchor.major + int(now.Sub(chromeAnchor.released)/chromeCadence)
}

// suspicion lists the signals in a request that real browsers rarely send
// over HTTPS, though some proxies and old systems can. Each one raises the
// starting difficulty. proto is the client's HTTP version, or "" if unknown.
func suspicion(h http.Header, proto string, https bool, now time.Time) []string {
	ua := h.Get("User-Agent")
	family, _, _ := strings.Cut(uaClass(ua), "-")
	if !https || family == "other" {
		return nil
	}
	var out []string
	if !strings.Contains(encodings(h.Get("Accept-Encoding")), "br") {
		out = append(out, "no-brotli")
	}
	if protoName(proto) == "h1" {
		out = append(out, "http1")
	}
	if family == "chrome" && strings.Contains(ua, "Chrome/") {
		major := uaVersion(ua, "Chrome/")
		if major > 0 && major < currentChrome(now)-chromeOutdated {
			out = append(out, "outdated-chrome")
		}
		if major >= minChromium && !strings.Contains(ua, "; wv)") && h.Get("Sec-CH-UA") != "" &&
			(h.Get("Sec-CH-UA-Mobile") == "" || h.Get("Sec-CH-UA-Platform") == "") {
			out = append(out, "partial-client-hints")
		}
	}
	return out
}
