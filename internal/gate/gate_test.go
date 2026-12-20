package gate

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ligustah/tollbooth/internal/config"
)

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"

func testConfig(t *testing.T, env map[string]string) *config.Config {
	t.Helper()
	base := map[string]string{
		"TOLLBOOTH_SECRET":           strings.Repeat("s", 32),
		"TOLLBOOTH_DIFFICULTY":       "8",
		"TOLLBOOTH_CLIENT_IP_HEADER": "X-Real-IP",
	}
	for k, v := range env {
		base[k] = v
	}
	cfg, err := config.Load(func(k string) string { return base[k] })
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func newTestGate(t *testing.T, env map[string]string) *Gate {
	t.Helper()
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "upstream")
	})
	g, err := New(testConfig(t, env), slog.New(slog.DiscardHandler), upstream)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	return g
}

type reqOpt func(*http.Request)

func withIP(ip string) reqOpt { return func(r *http.Request) { r.Header.Set("X-Real-IP", ip) } }
func withUA(ua string) reqOpt { return func(r *http.Request) { r.Header.Set("User-Agent", ua) } }
func withHeader(k, v string) reqOpt {
	return func(r *http.Request) { r.Header.Set(k, v) }
}
func withCookie(c *http.Cookie) reqOpt { return func(r *http.Request) { r.AddCookie(c) } }

func do(g http.Handler, method, target string, body io.Reader, opts ...reqOpt) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, body)
	r.Header.Set("X-Real-IP", "203.0.113.7")
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w
}

var challengeAttr = regexp.MustCompile(`data-challenge="([^"]+)"`)

func solve(t *testing.T, page string) (token, nonce string) {
	t.Helper()
	m := challengeAttr.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no challenge in page:\n%s", page)
	}
	token = m[1]
	parts := strings.Split(token, ".")
	d, _ := strconv.Atoi(parts[1])
	for n := 0; ; n++ {
		if checkWork(parts[2], strconv.Itoa(n), d) {
			return token, strconv.Itoa(n)
		}
	}
}

func verify(g http.Handler, token, nonce string, opts ...reqOpt) *httptest.ResponseRecorder {
	form := url.Values{"t": {token}, "n": {nonce}}
	opts = append([]reqOpt{withHeader("Content-Type", "application/x-www-form-urlencoded")}, opts...)
	return do(g, http.MethodPost, Prefix+"verify", strings.NewReader(form.Encode()), opts...)
}

// solvePass solves a challenge as ip and returns the pass cookie.
func solvePass(t *testing.T, g http.Handler, ip string, opts ...reqOpt) *http.Cookie {
	t.Helper()
	opts = append(opts, withIP(ip))
	w := do(g, http.MethodGet, "/thread-1.html", nil, opts...)
	token, nonce := solve(t, w.Body.String())
	v := verify(g, token, nonce, opts...)
	if v.Code != http.StatusNoContent {
		t.Fatalf("verify: %d %s", v.Code, v.Body)
	}
	cookies := v.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies: %v", cookies)
	}
	return cookies[0]
}

func TestChallengeFlow(t *testing.T) {
	g := newTestGate(t, nil)

	w := do(g, http.MethodGet, "/thread-1.html?page=2", nil)
	if w.Code != http.StatusPaymentRequired || !strings.Contains(w.Body.String(), `id="tollbooth"`) {
		t.Fatalf("want challenge page, got %d %s", w.Code, w.Body)
	}
	if cc := w.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("Cache-Control = %q", cc)
	}

	c := solvePass(t, g, "203.0.113.7")
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.MaxAge != (7+30)*24*3600 {
		t.Errorf("cookie attributes: %+v", c)
	}

	if w := do(g, http.MethodGet, "/thread-1.html?page=2", nil, withCookie(c)); w.Body.String() != "upstream" {
		t.Errorf("with pass: %d %s", w.Code, w.Body)
	}
	if w := do(g, http.MethodGet, Prefix+"check", nil, withCookie(c)); w.Code != http.StatusNoContent {
		t.Errorf("check: %d", w.Code)
	}
	if w := do(g, http.MethodGet, "/", nil, withCookie(c), withIP("198.51.100.1")); w.Code != http.StatusPaymentRequired {
		t.Errorf("pass from another IP: %d", w.Code)
	}
}

func TestIPv6PrefixBinding(t *testing.T) {
	g := newTestGate(t, nil)
	c := solvePass(t, g, "2001:db8:1:2::1")
	if w := do(g, http.MethodGet, "/", nil, withCookie(c), withIP("2001:db8:1:2:abcd::9")); w.Code != http.StatusOK {
		t.Errorf("same /64: %d", w.Code)
	}
	if w := do(g, http.MethodGet, "/", nil, withCookie(c), withIP("2001:db8:1:3::1")); w.Code != http.StatusPaymentRequired {
		t.Errorf("other /64: %d", w.Code)
	}
}

func TestVerifyRejects(t *testing.T) {
	g := newTestGate(t, nil)
	page := do(g, http.MethodGet, "/", nil).Body.String()
	token, nonce := solve(t, page)

	if w := verify(g, token, nonce, withIP("198.51.100.1")); w.Body.String() != "bad-signature" {
		t.Errorf("other IP: %d %s", w.Code, w.Body)
	}
	if w := verify(g, token, "x"+nonce); w.Body.String() != "insufficient-work" {
		t.Errorf("bad nonce: %d %s", w.Code, w.Body)
	}
	if w := verify(g, token, nonce); w.Code != http.StatusNoContent {
		t.Fatalf("first: %d %s", w.Code, w.Body)
	}
	if w := verify(g, token, nonce); w.Body.String() != "replayed" {
		t.Errorf("replay: %d %s", w.Code, w.Body)
	}

	g.now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	token, nonce = solve(t, do(g, http.MethodGet, "/", nil).Body.String())
	g.now = func() time.Time { return time.Now().Add(37 * time.Minute) }
	if w := verify(g, token, nonce); w.Body.String() != "expired" {
		t.Errorf("expired: %d %s", w.Code, w.Body)
	}
	if w := do(g, http.MethodGet, Prefix+"verify", nil); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET verify: %d", w.Code)
	}
}

func TestPassExpiry(t *testing.T) {
	g := newTestGate(t, map[string]string{"TOLLBOOTH_PASS_TTL": "1h"})
	c := solvePass(t, g, "203.0.113.7")
	g.now = func() time.Time { return time.Now().Add(61 * time.Minute) }
	if w := do(g, http.MethodGet, "/", nil, withCookie(c)); w.Code != http.StatusPaymentRequired {
		t.Errorf("expired pass: %d", w.Code)
	}
}

func TestPassRenewal(t *testing.T) {
	g := newTestGate(t, map[string]string{"TOLLBOOTH_PASS_TTL": "1h"})
	old := solvePass(t, g, "203.0.113.7")
	at := func(d time.Duration) { g.now = func() time.Time { return time.Now().Add(d) } }
	renewed := func(w *httptest.ResponseRecorder) *http.Cookie {
		t.Helper()
		if w.Code != http.StatusOK {
			t.Fatalf("status %d", w.Code)
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == "tollbooth" {
				return c
			}
		}
		return nil
	}

	at(20 * time.Minute)
	if c := renewed(do(g, http.MethodGet, "/", nil, withCookie(old))); c != nil {
		t.Errorf("renewed early: %v", c)
	}
	at(40 * time.Minute)
	fresh := renewed(do(g, http.MethodGet, "/", nil, withCookie(old)))
	if fresh == nil {
		t.Fatal("not renewed past half its lifetime")
	}

	at(90 * time.Minute)
	if w := do(g, http.MethodGet, "/", nil, withCookie(old)); w.Code != http.StatusPaymentRequired {
		t.Errorf("old pass: %d", w.Code)
	}
	if w := do(g, http.MethodGet, "/", nil, withCookie(fresh)); w.Code != http.StatusOK {
		t.Errorf("renewed pass: %d", w.Code)
	}
}

func TestAuthRenewal(t *testing.T) {
	renewCookie := func(w *httptest.ResponseRecorder) bool {
		for _, c := range w.Result().Cookies() {
			if c.Name == "tollbooth" {
				return true
			}
		}
		return false
	}
	setup := func(mode string) (func(method, uri string, c *http.Cookie) *httptest.ResponseRecorder, *http.Cookie, *http.Cookie) {
		g := newTestGate(t, map[string]string{"TOLLBOOTH_PASS_TTL": "1h", "TOLLBOOTH_AUTH_RENEW": mode})
		c, other := solvePass(t, g, "203.0.113.7"), solvePass(t, g, "203.0.113.7")
		g.now = func() time.Time { return time.Now().Add(40 * time.Minute) }
		auth := func(method, uri string, c *http.Cookie) *httptest.ResponseRecorder {
			return do(g, http.MethodGet, Prefix+"auth", nil, withCookie(c),
				withHeader("X-Forwarded-Method", method), withHeader("X-Forwarded-Uri", uri))
		}
		return auth, c, other
	}

	t.Run("redirect", func(t *testing.T) {
		auth, old, other := setup("redirect")
		w := auth("GET", "/showthread.php?tid=5", old)
		if w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != "/showthread.php?tid=5" || !renewCookie(w) {
			t.Fatalf("GET: %d %q cookie=%v", w.Code, w.Header().Get("Location"), renewCookie(w))
		}
		if w := auth("GET", "/", old); w.Code != http.StatusOK {
			t.Errorf("same old pass again: %d, want 200", w.Code)
		}

		for _, uri := range []string{"//evil.example/", `/\evil.example/`} {
			if w := auth("GET", uri, other); w.Code != http.StatusOK {
				t.Errorf("%s: %d, want 200", uri, w.Code)
			}
		}
		if w := auth("POST", "/newreply.php", other); w.Code != http.StatusOK || !renewCookie(w) {
			t.Errorf("POST: %d cookie=%v", w.Code, renewCookie(w))
		}
	})

	t.Run("cookie", func(t *testing.T) {
		auth, old, _ := setup("cookie")
		if w := auth("GET", "/", old); w.Code != http.StatusOK || !renewCookie(w) {
			t.Errorf("GET: %d cookie=%v", w.Code, renewCookie(w))
		}
	})
}

func TestMethods(t *testing.T) {
	g := newTestGate(t, nil)
	post := do(g, http.MethodPost, "/newreply.php", strings.NewReader("message=hi"))
	if post.Code != http.StatusPaymentRequired || !strings.Contains(post.Body.String(), `data-mode="resubmit"`) {
		t.Errorf("POST: %d %s", post.Code, post.Body)
	}
	if w := do(g, http.MethodOptions, "/", nil); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "tollbooth") {
		t.Errorf("OPTIONS: %d %s", w.Code, w.Body)
	}
	if w := do(g, http.MethodHead, "/", nil); w.Code != http.StatusPaymentRequired {
		t.Errorf("HEAD: %d", w.Code)
	}
}

func TestBypass(t *testing.T) {
	g := newTestGate(t, map[string]string{
		"TOLLBOOTH_BYPASS_PATH":    `^/(misc\.php\?twc=auth|robots\.txt$)`,
		"TOLLBOOTH_BYPASS_COOKIES": `mybbuser=^[0-9]+_[A-Za-z0-9]{50}$ othersession`,
	})
	member := &http.Cookie{Name: "mybbuser", Value: "12_" + strings.Repeat("a", 50)}
	cases := []struct {
		name   string
		target string
		opts   []reqOpt
		want   int
	}{
		{"path", "/misc.php?twc=auth&x=1", nil, 200},
		{"robots", "/robots.txt", nil, 200},
		{"path prefix only", "/robots.txt.php", nil, 402},
		{"member", "/", []reqOpt{withCookie(member)}, 200},
		{"forged member", "/", []reqOpt{withCookie(&http.Cookie{Name: "mybbuser", Value: "x"})}, 402},
		{"any value", "/", []reqOpt{withCookie(&http.Cookie{Name: "othersession", Value: "1"})}, 200},
	}
	for _, c := range cases {
		if w := do(g, http.MethodGet, c.target, nil, c.opts...); w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
	}
}

type fakeResolver map[string][]string

func (f fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	return f[addr], nil
}

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, a := range f[host] {
		out = append(out, netip.MustParseAddr(a))
	}
	return out, nil
}

func TestBots(t *testing.T) {
	g := newTestGate(t, nil)
	g.bots.resolver = fakeResolver{
		"66.249.66.1":                            {"crawl-66-249-66-1.googlebot.com."},
		"crawl-66-249-66-1.googlebot.com":        {"66.249.66.1"},
		"203.0.113.9":                            {"evil.googlebot.com.attacker.net."},
		"evil.googlebot.com.attacker.net":        {"203.0.113.9"},
		"198.51.100.5":                           {"crawl-66-249-66-1.googlebot.com."},
		"35.208.10.138":                          {"138.10.208.35.bc.googleusercontent.com."},
		"138.10.208.35.bc.googleusercontent.com": {"35.208.10.138"},
	}
	googlebot := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	cases := []struct {
		ua, ip string
		want   int
	}{
		{googlebot, "66.249.66.1", 200},
		{googlebot, "203.0.113.9", 402},
		{googlebot, "198.51.100.5", 402},  // forward lookup doesn't match
		{googlebot, "35.208.10.138", 402}, // any Google Cloud VM
		{"Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)", "203.0.113.1", 200},
		{"facebookexternalhit/1.1", "203.0.113.1", 200},
		{"curl/8.0", "203.0.113.1", 402},
	}
	for _, c := range cases {
		if w := do(g, http.MethodGet, "/", nil, withUA(c.ua), withIP(c.ip)); w.Code != c.want {
			t.Errorf("%s from %s: %d, want %d", c.ua, c.ip, w.Code, c.want)
		}
	}
}

func TestBotAllowance(t *testing.T) {
	g := newTestGate(t, map[string]string{"TOLLBOOTH_BOT_ALLOWANCE": "3"})
	now := time.Now()
	g.now = func() time.Time { return now }
	get := func(ua string) int { return do(g, http.MethodGet, "/", nil, withUA(ua), withIP("203.0.113.1")).Code }
	discord := "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)"

	for i := range 3 {
		if c := get(discord); c != 200 {
			t.Fatalf("request %d within allowance: %d", i+1, c)
		}
	}
	if c := get(discord); c != 402 {
		t.Fatalf("past allowance: %d, want 402", c)
	}
	if c := get("facebookexternalhit/1.1"); c != 200 {
		t.Fatalf("another bot: %d, want 200", c)
	}
	now = now.Add(20 * time.Second)
	if c := get(discord); c != 200 {
		t.Fatalf("after refill: %d, want 200", c)
	}
	if c := get(discord); c != 402 {
		t.Fatalf("refill is one per 20s: %d, want 402", c)
	}
}

func TestBrowserChecks(t *testing.T) {
	g := newTestGate(t, nil)
	https := withHeader("X-Forwarded-Proto", "https")
	real := []reqOpt{https}
	for k, v := range chromeHeaders(currentChrome(time.Now())) {
		real = append(real, withHeader(k, v[0]))
	}

	isChallenge := func(w *httptest.ResponseRecorder) bool { return strings.Contains(w.Body.String(), `id="tollbooth"`) }

	if w := do(g, http.MethodGet, "/", nil, real...); !isChallenge(w) {
		t.Errorf("real chrome blocked: %d %s", w.Code, w.Body)
	}
	fakes := map[string][]reqOpt{
		"no sec-fetch": {https, withUA(chromeUA)},
		"no hints":     {https, withUA(chromeUA), withHeader("Sec-Fetch-Mode", "navigate")},
		"version":      append(append([]reqOpt{}, real...), withHeader("Sec-CH-UA", `"Chromium";v="131"`)),
		"platform":     append(append([]reqOpt{}, real...), withHeader("Sec-CH-UA-Platform", `"macOS"`)),
		"mobile":       append(append([]reqOpt{}, real...), withHeader("Sec-CH-UA-Mobile", "?1")),
		"firefox":      {https, withUA("Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0")},
		"safari":       {https, withUA("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1")},
	}
	for name, opts := range fakes {
		w := do(g, http.MethodGet, "/", nil, opts...)
		if !isChallenge(w) {
			t.Errorf("%s: no challenge: %d %s", name, w.Code, w.Body)
			continue
		}
		if c := classOf(t, w.Body.String()); !strings.HasSuffix(c, "-risky") {
			t.Errorf("%s: counted in %s", name, c)
		}
	}
	for name, opts := range map[string][]reqOpt{"real chrome": real, "plain http": {withUA(chromeUA)}} {
		if c := classOf(t, do(g, http.MethodGet, "/", nil, opts...).Body.String()); strings.HasSuffix(c, "-risky") {
			t.Errorf("%s: counted in %s", name, c)
		}
	}
}

func TestRiskyCIDR(t *testing.T) {
	g := newTestGate(t, map[string]string{"TOLLBOOTH_RISKY_CIDRS": "198.51.100.0/24, 2001:db8::/32", "TOLLBOOTH_RISK_BITS": "3"})
	base := g.cfg.Difficulty
	for ip, want := range map[string]int{"198.51.100.20": base + 3, "2001:db8::1": base + 3, "203.0.113.1": base} {
		if d := difficultyOf(t, do(g, http.MethodGet, "/", nil, withIP(ip)).Body.String()); d != strconv.Itoa(want) {
			t.Errorf("%s: difficulty %s, want %d", ip, d, want)
		}
	}
}

func TestForwardAuth(t *testing.T) {
	g, err := New(testConfig(t, nil), slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatal(err)
	}
	auth := func(method, uri string, opts ...reqOpt) *httptest.ResponseRecorder {
		opts = append([]reqOpt{withHeader("X-Forwarded-Method", method), withHeader("X-Forwarded-Uri", uri)}, opts...)
		return do(g, http.MethodGet, Prefix+"auth", nil, opts...)
	}
	w := auth("GET", "/showthread.php?tid=5")
	if w.Code != http.StatusPaymentRequired {
		t.Fatalf("no token: %d", w.Code)
	}
	token, nonce := solve(t, w.Body.String())
	v := verify(g, token, nonce)
	c := v.Result().Cookies()[0]
	if w := auth("GET", "/showthread.php?tid=5", withCookie(c)); w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Errorf("with token: %d", w.Code)
	}
	if w := auth("POST", "/newreply.php"); !strings.Contains(w.Body.String(), `data-mode="resubmit"`) {
		t.Errorf("POST: %d", w.Code)
	}
	if w := do(g, http.MethodGet, "/", nil); w.Code != http.StatusNotFound {
		t.Errorf("no upstream: %d", w.Code)
	}
}

func TestCustomTemplate(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.html", `<html><body><img src="{{.AssetsURL}}logo.png">{{.Heading}}{{template "widget" .}}</body></html>`)
	if _, err := newPages("", good); err != nil {
		t.Errorf("good template: %v", err)
	}
	bad := write("bad.html", `<html>{{.Heading}}</html>`)
	if _, err := newPages("", bad); err == nil {
		t.Error("template without widget accepted")
	}
}

func TestReplaySetBounded(t *testing.T) {
	s := newReplaySet(time.Minute, 2)
	now := time.Now()
	if !s.add("a", now) || !s.add("b", now) {
		t.Fatal("add failed")
	}
	if s.add("c", now) {
		t.Error("over capacity accepted")
	}
	if !s.add("c", now.Add(time.Minute)) {
		t.Error("rotation did not free capacity")
	}
	if s.add("a", now.Add(time.Minute)) {
		t.Error("previous generation forgotten too early")
	}
	if !s.add("a", now.Add(2*time.Minute)) {
		t.Error("old generation never dropped")
	}
}

func BenchmarkChallenge(b *testing.B) {
	cfg, _ := config.Load(func(k string) string {
		return map[string]string{"TOLLBOOTH_SECRET": strings.Repeat("s", 32)}[k]
	})
	g, _ := New(cfg, slog.New(slog.DiscardHandler), http.NotFoundHandler())
	r := httptest.NewRequest(http.MethodGet, "/thread-123-post-456.html", nil)
	r.Header.Set("User-Agent", chromeUA)
	r.Header.Set("Accept-Language", "en-US,en;q=0.9")
	b.ReportAllocs()
	for b.Loop() {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
	}
}
