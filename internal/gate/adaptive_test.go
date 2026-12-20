package gate

import (
	"log/slog"
	"net/http"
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

func TestAdaptiveEscalation(t *testing.T) {
	a := newAdaptive(16, 20, 30, 4, slog.New(slog.DiscardHandler))
	solve := func(class string, n int) {
		for range n {
			a.solved(class)
		}
	}

	for range 60 {
		solve("chrome-windows", 5)
		a.tick()
	}
	if d := a.difficulty("chrome-windows"); d != 16 {
		t.Fatalf("normal traffic escalated to %d", d)
	}

	for i := range 6 {
		solve("chrome-windows", 500)
		solve("safari-ios", 2)
		a.tick()
		if want := min(17+i, 20); a.difficulty("chrome-windows") != want {
			t.Fatalf("tick %d: difficulty %d, want %d", i, a.difficulty("chrome-windows"), want)
		}
	}
	if d := a.difficulty("safari-ios"); d != 16 {
		t.Errorf("other class escalated to %d", d)
	}

	for i := range adaptiveQuietTick*4 - 1 {
		a.tick()
		if a.difficulty("chrome-windows") == 16 {
			t.Fatalf("back to base after %d quiet ticks, want %d", i+1, adaptiveQuietTick*4)
		}
	}
	a.tick()
	if d := a.difficulty("chrome-windows"); d != 16 {
		t.Errorf("after quiet period: %d", d)
	}
}

func TestAdaptiveDisabled(t *testing.T) {
	a := newAdaptive(16, 16, 1, 4, slog.New(slog.DiscardHandler))
	for range 100 {
		a.solved("chrome-windows")
	}
	a.tick()
	if d := a.difficulty("chrome-windows"); d != 16 {
		t.Errorf("escalated with max == base: %d", d)
	}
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
	g.adaptive.state(uaClass(chromeUA)).level = 4
	g.adaptive.mu.Unlock()

	if d := difficultyOf(t, do(g, http.MethodGet, "/", nil, ua).Body.String()); d != "12" {
		t.Fatalf("escalated first visit: difficulty %s, want 12", d)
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
	page := do(g, http.MethodGet, "/", nil, ua, withCookie(c), withIP(ips[1])).Body.String()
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
