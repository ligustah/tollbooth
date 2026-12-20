package gate

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestUAClass(t *testing.T) {
	for ua, want := range map[string]string{
		chromeUA: "chrome-windows",
		"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36":                   "chrome-android",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1": "safari-ios",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0 Mobile/15E148 Safari/604.1":  "chrome-ios",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:135.0) Gecko/20100101 Firefox/135.0":                                                    "firefox-mac",
		"curl/8.0": "other-other",
	} {
		if got := uaClass(ua); got != want {
			t.Errorf("uaClass(%q) = %q, want %q", ua, got, want)
		}
	}
}

const (
	realFP    = "chrome-windows|h2|gzip+deflate+br+zstd|de-de|abc"
	crawlerFP = "chrome-windows|h1|gzip|zh-cn|xyz"
)

func solveN(a *adaptive, class, fp string, n int) {
	for range n {
		a.difficulty(class, fp)
		a.solved(class, bucketID(fp))
	}
}

func TestAdaptiveFingerprintIsolation(t *testing.T) {
	a := newAdaptive(16, 28, 30, 4, slog.New(slog.DiscardHandler))
	for range 60 {
		solveN(a, "chrome-windows", realFP, 5)
		a.tick()
	}
	if d := a.difficulty("chrome-windows", realFP); d != 16 {
		t.Fatalf("normal traffic escalated to %d", d)
	}

	solveN(a, "chrome-windows", crawlerFP, 500)
	solveN(a, "chrome-windows", realFP, 5)
	a.tick()
	if d := a.difficulty("chrome-windows", crawlerFP); d != 20 {
		t.Errorf("crawler fingerprint at %d, want 20 (16 + log2(500/30))", d)
	}
	if d := a.difficulty("chrome-windows", realFP); d != 16 {
		t.Errorf("real fingerprint in the same class at %d, want 16", d)
	}
	for range 3 {
		solveN(a, "chrome-windows", crawlerFP, 500)
		a.tick()
	}
	if d := a.difficulty("chrome-windows", crawlerFP); d != 28 {
		t.Errorf("crawler fingerprint at %d, want ceiling 28", d)
	}

	for i := range adaptiveQuietTick*12 - 1 {
		a.tick()
		if a.difficulty("chrome-windows", crawlerFP) == 16 {
			t.Fatalf("back to base after %d quiet ticks, want %d", i+1, adaptiveQuietTick*12)
		}
	}
	a.tick()
	if d := a.difficulty("chrome-windows", crawlerFP); d != 16 {
		t.Errorf("after quiet period: %d", d)
	}
}

func TestAdaptiveClassWhenSpread(t *testing.T) {
	a := newAdaptive(16, 28, 30, 4, slog.New(slog.DiscardHandler))
	for i := range 200 {
		solveN(a, "chrome-windows", "chrome-windows|h1|gzip|en-us|"+strconv.Itoa(i), 2)
	}
	solveN(a, "safari-ios", "safari-ios|h2|br|en-us|q", 3)
	a.tick()
	if d := a.difficulty("chrome-windows", realFP); d != 19 {
		t.Errorf("class at %d, want 19 (16 + log2(400/30))", d)
	}
	if d := a.difficulty("safari-ios", "safari-ios|h2|br|en-us|q"); d != 16 {
		t.Errorf("other class at %d", d)
	}
}

func TestAdaptiveBounded(t *testing.T) {
	a := newAdaptive(16, 28, 30, 4, slog.New(slog.DiscardHandler))
	for i := range maxFingerprints + 100 {
		solveN(a, "chrome-windows", strconv.Itoa(i), 1)
	}
	if len(a.prints) != maxFingerprints || len(a.labels) > maxFingerprints {
		t.Errorf("%d buckets, %d labels", len(a.prints), len(a.labels))
	}
	for range baselineHalfLife * 8 {
		a.tick()
	}
	if len(a.prints) != 0 {
		t.Errorf("%d idle buckets kept", len(a.prints))
	}
}

func TestAdaptiveDisabled(t *testing.T) {
	a := newAdaptive(16, 16, 1, 4, slog.New(slog.DiscardHandler))
	solveN(a, "chrome-windows", crawlerFP, 100)
	a.tick()
	if d := a.difficulty("chrome-windows", crawlerFP); d != 16 {
		t.Errorf("escalated with max == base: %d", d)
	}
}

func TestFingerprint(t *testing.T) {
	h := http.Header{
		"User-Agent":      {chromeUA},
		"Accept-Encoding": {"gzip, deflate, br, zstd"},
		"Accept-Language": {"de-DE,de;q=0.9"},
		"Sec-Fetch-Mode":  {"navigate"},
		"Cookie":          {"a=b"},
		"X-Real-Ip":       {"1.2.3.4"},
		"X-Client-Proto":  {"HTTP/2.0"},
	}
	fp := fingerprint(h, "HTTP/2.0", "X-Client-Proto")
	if !strings.HasPrefix(fp, "chrome-windows|h2|gzip+deflate+br+zstd|de-de|") {
		t.Errorf("fingerprint = %q", fp)
	}
	h.Del("Cookie")
	h.Set("X-Forwarded-For", "5.6.7.8")
	if got := fingerprint(h, "HTTP/2.0", "X-Client-Proto"); got != fp {
		t.Errorf("proxy and cookie headers changed the fingerprint: %q vs %q", got, fp)
	}
	h.Set("Sec-Fetch-Site", "none")
	if got := fingerprint(h, "HTTP/2.0", "X-Client-Proto"); got == fp {
		t.Error("header set change not reflected")
	}
}

func containsNotice(page string) bool { return strings.Contains(page, `class="tb-notice"`) }

func classOf(t *testing.T, page string) string {
	t.Helper()
	m := challengeAttr.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no challenge in page")
	}
	return strings.Split(m[1], ".")[4]
}

func difficultyOf(t *testing.T, page string) string {
	t.Helper()
	m := challengeAttr.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no challenge in page")
	}
	return strings.Split(m[1], ".")[1]
}

func TestReturningVisitor(t *testing.T) {
	g := newTestGate(t, map[string]string{"TOLLBOOTH_RETURNING_LIMIT": "2"})
	ua := withUA(chromeUA)
	g.adaptive.mu.Lock()
	g.adaptive.classes[uaClass(chromeUA)] = &bucket{class: uaClass(chromeUA), level: 4}
	g.adaptive.mu.Unlock()

	page := do(g, http.MethodGet, "/", nil, ua).Body.String()
	if d := difficultyOf(t, page); d != "12" {
		t.Fatalf("escalated first visit: difficulty %s, want 12", d)
	}
	if !containsNotice(page) {
		t.Error("escalated page lacks the notice")
	}
	if containsNotice(do(g, http.MethodGet, "/", nil).Body.String()) {
		t.Error("base page shows the notice")
	}
	c := solvePass(t, g, "203.0.113.7", ua)
	lineage := strings.Split(c.Value, ".")[1]

	ips := []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}
	for i, ip := range ips {
		page := do(g, http.MethodGet, "/", nil, ua, withCookie(c), withIP(ip)).Body.String()
		want := "8"
		if i == 2 {
			want = "12" // limit of 2 used up
		}
		if d := difficultyOf(t, page); d != want {
			t.Fatalf("IP change %d: difficulty %s, want %s", i+1, d, want)
		}
		if i == 2 {
			break
		}
		token, nonce := solve(t, page)
		v := verify(g, token, nonce, ua, withIP(ip))
		if v.Code != http.StatusNoContent {
			t.Fatalf("verify: %d %s", v.Code, v.Body)
		}
		c = v.Result().Cookies()[0]
		if got := strings.Split(c.Value, ".")[1]; got != lineage {
			t.Errorf("lineage changed: %s -> %s", lineage, got)
		}
	}

	g.now = func() time.Time { return time.Now().Add(7*24*time.Hour + 31*24*time.Hour) }
	page = do(g, http.MethodGet, "/", nil, ua, withCookie(c), withIP(ips[1])).Body.String()
	if !strings.Contains(page, ".-.") {
		t.Error("pass past the grace period still treated as returning")
	}
}

func TestReturningLimitAtVerify(t *testing.T) {
	g := newTestGate(t, map[string]string{"TOLLBOOTH_RETURNING_LIMIT": "1"})
	c := solvePass(t, g, "203.0.113.7")
	var tokens [2][2]string
	for i, ip := range []string{"198.51.100.1", "198.51.100.1"} {
		page := do(g, http.MethodGet, "/", nil, withCookie(c), withIP(ip)).Body.String()
		tokens[i][0], tokens[i][1] = solve(t, page)
	}
	if v := verify(g, tokens[0][0], tokens[0][1], withIP("198.51.100.1")); v.Code != http.StatusNoContent {
		t.Fatalf("first: %d", v.Code)
	}
	if v := verify(g, tokens[1][0], tokens[1][1], withIP("198.51.100.1")); v.Code != http.StatusConflict || v.Body.String() != "returning-limit" {
		t.Errorf("second: %d %s", v.Code, v.Body)
	}
}
