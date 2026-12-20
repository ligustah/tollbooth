package gate

import (
	"net/http"
	"strconv"
	"strings"
)

// Minimum versions from which a browser is known to send Sec-Fetch-* (and,
// for Chromium, Sec-CH-UA) on every HTTPS request, with some margin.
const (
	minChromium = 90
	minFirefox  = 90
	minSafari   = 17
)

// fakeBrowser reports why the request's headers contradict the browser its
// User-Agent claims to be, or "" if they don't. It only flags combinations no
// real browser of that version produces over HTTPS, so it is skipped for
// plain HTTP, where browsers omit these headers.
func fakeBrowser(h http.Header, https bool) string {
	if !https {
		return ""
	}
	ua := h.Get("User-Agent")
	switch {
	case strings.Contains(ua, "Firefox/"):
		if uaVersion(ua, "Firefox/") >= minFirefox && h.Get("Sec-Fetch-Mode") == "" {
			return "firefox-without-sec-fetch"
		}
	case strings.Contains(ua, "Chrome/"):
		major := uaVersion(ua, "Chrome/")
		if major < minChromium {
			return ""
		}
		if h.Get("Sec-Fetch-Mode") == "" {
			return "chrome-without-sec-fetch"
		}
		if strings.Contains(ua, "; wv)") {
			return "" // Android WebView: client hints vary by app.
		}
		return chromeClientHints(h, ua, major)
	case strings.Contains(ua, "Safari/") && strings.Contains(ua, "Version/") && !strings.Contains(ua, "Android"):
		if uaVersion(ua, "Version/") >= minSafari && h.Get("Sec-Fetch-Mode") == "" {
			return "safari-without-sec-fetch"
		}
	}
	return ""
}

func chromeClientHints(h http.Header, ua string, major int) string {
	brands := h.Get("Sec-CH-UA")
	if brands == "" {
		return "chrome-without-client-hints"
	}
	if !brandsHaveVersion(brands, major) {
		return "chrome-version-mismatch"
	}
	switch mobile := h.Get("Sec-CH-UA-Mobile"); {
	case mobile == "?1" && !strings.Contains(ua, "Mobile"),
		mobile == "?0" && strings.Contains(ua, "Mobile"):
		return "chrome-mobile-mismatch"
	}
	platform := strings.Trim(h.Get("Sec-CH-UA-Platform"), `"`)
	for _, p := range [...]struct{ hint, ua string }{{"Windows", "Windows NT"}, {"macOS", "Macintosh"}} {
		if platform != "" && (platform == p.hint) != strings.Contains(ua, p.ua) {
			return "chrome-platform-mismatch"
		}
	}
	return ""
}

// brandsHaveVersion reports whether a Chromium or Chrome brand in a
// Sec-CH-UA list (`"Chromium";v="130", "Not?A_Brand";v="99"`) has major.
func brandsHaveVersion(brands string, major int) bool {
	want := `v="` + strconv.Itoa(major) + `"`
	for b := range strings.SplitSeq(brands, ",") {
		name, version, ok := strings.Cut(strings.TrimSpace(b), ";")
		if ok && strings.Contains(name, "Chrom") && strings.TrimSpace(version) == want {
			return true
		}
	}
	return false
}

// uaVersion parses the major version following token in ua, or returns 0.
func uaVersion(ua, token string) int {
	_, rest, ok := strings.Cut(ua, token)
	if !ok {
		return 0
	}
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	n, _ := strconv.Atoi(rest[:end])
	return n
}
