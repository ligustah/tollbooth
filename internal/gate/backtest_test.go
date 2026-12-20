package gate

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestBacktest replays a Caddy JSON access log through the gate's pricing,
// assuming every client that is not blocked solves its challenge. It runs only
// when TOLLBOOTH_BACKTEST_LOG names the log file.
func TestBacktest(t *testing.T) {
	path := os.Getenv("TOLLBOOTH_BACKTEST_LOG")
	if path == "" {
		t.Skip("TOLLBOOTH_BACKTEST_LOG not set")
	}
	reqs := loadCaddyLog(t, path)
	for _, p := range []backtestParams{
		{base: 16, max: 28, minRate: 30, factor: 4, suspicion: 0},
		{base: 16, max: 28, minRate: 30, factor: 4, suspicion: 4},
		{base: 16, max: 28, minRate: 10, factor: 4, suspicion: 4},
	} {
		t.Run(fmt.Sprintf("minRate=%d,suspicion=%d", p.minRate, p.suspicion), func(t *testing.T) {
			backtest(t, reqs, p)
		})
	}
}

type logReq struct {
	ts     time.Time
	ip     netip.Addr
	method string
	uri    string
	ua     string
	status int
	proto  string
	header http.Header
}

// staticRE marks subresource requests, which are never gated.
var staticRE = regexp.MustCompile(`(?i)\.(css|js|png|gif|jpe?g|webp|svg|ico|woff2?)(\?|$)`)

// assetRE marks stylesheet and script loads, which crawlers rarely make.
var assetRE = regexp.MustCompile(`(?i)\.(css|js)(\?|$)`)

// bypassed reports whether the front proxy skips the gate for uri, using
// TOLLBOOTH_BYPASS_PATH as the runtime config does.
func bypassed(uri string) bool {
	if staticRE.MatchString(uri) {
		return true
	}
	p := os.Getenv("TOLLBOOTH_BYPASS_PATH")
	return p != "" && regexp.MustCompile(p).MatchString(uri)
}

func loadCaddyLog(t *testing.T, path string) []logReq {
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []logReq
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		line := sc.Bytes()
		if i := strings.IndexByte(string(line[:min(len(line), 40)]), '{'); i >= 0 {
			line = line[i:]
		}
		var e struct {
			TS      float64 `json:"ts"`
			Status  int     `json:"status"`
			Request struct {
				ClientIP string              `json:"client_ip"`
				Proto    string              `json:"proto"`
				Method   string              `json:"method"`
				URI      string              `json:"uri"`
				Headers  map[string][]string `json:"headers"`
			} `json:"request"`
		}
		if json.Unmarshal(line, &e) != nil || e.Request.ClientIP == "" {
			continue
		}
		ip, err := netip.ParseAddr(e.Request.ClientIP)
		if err != nil {
			continue
		}
		sec, frac := math.Modf(e.TS)
		r := logReq{ts: time.Unix(int64(sec), int64(frac*1e9)), ip: ip.Unmap(), method: e.Request.Method,
			uri: e.Request.URI, status: e.Status, proto: e.Request.Proto, header: http.Header{}}
		for k, v := range e.Request.Headers {
			r.header[http.CanonicalHeaderKey(k)] = v
		}
		r.ua = r.header.Get("User-Agent")
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ts.Before(out[j].ts) })
	return out
}

type backtestParams struct {
	base, max, minRate, suspicion int
	factor                        float64
}

// Solve rates in hashes per second: a desktop browser with 8 workers, a
// phone as measured on a mid-2020s Android, one server core running the
// page's JavaScript.
const (
	desktopRate = 28e6
	phoneRate   = 7e6
	coreRate    = 3.5e6
)

func backtest(t *testing.T, reqs []logReq, p backtestParams) {
	a := newAdaptive(p.base, p.max, p.minRate, p.factor, slog.New(slog.DiscardHandler))

	browserLike := map[string]bool{}
	for _, r := range reqs {
		if assetRE.MatchString(r.uri) {
			browserLike[ipKey(r.ip, 64)] = true
		}
	}

	type group struct {
		ips, blocked, suspicious, elevated int
		waits                              []float64
		coreSeconds                        float64
	}
	groups := map[bool]*group{false: {}, true: {}}
	slowPrints := map[string]int{}
	seen := map[string]bool{}
	next := reqs[0].ts.Truncate(time.Minute).Add(time.Minute)
	for _, r := range reqs {
		for !r.ts.Before(next) {
			a.tick()
			next = next.Add(time.Minute)
		}
		key := ipKey(r.ip, 64)
		if bypassed(r.uri) || r.status == 403 || r.status == 429 || seen[key] {
			continue
		}
		seen[key] = true
		g := groups[browserLike[key]]
		g.ips++
		if fakeBrowser(r.header, true) != "" {
			g.blocked++
			continue
		}
		class, fp := uaClass(r.ua), fingerprint(r.header, r.proto)
		signals := suspicion(r.header, r.proto, true, r.ts)
		d := min(a.difficulty(class, fp)+len(signals)*p.suspicion, p.max)
		a.solved(class, bucketID(fp))
		if len(signals) > 0 {
			g.suspicious++
		}
		if d > p.base {
			g.elevated++
		}
		hashes := math.Pow(2, float64(d))
		rate := desktopRate
		if strings.HasSuffix(class, "-android") || strings.HasSuffix(class, "-ios") {
			rate = phoneRate
		}
		g.waits = append(g.waits, hashes/rate)
		g.coreSeconds += hashes / coreRate
		if browserLike[key] && hashes/rate > 1 {
			slowPrints[fmt.Sprintf("d=%d %s %v", d, fp, signals)]++
		}
	}

	t.Logf("log span %s, %d requests", reqs[len(reqs)-1].ts.Sub(reqs[0].ts).Round(time.Minute), len(reqs))
	for _, browser := range []bool{false, true} {
		g := groups[browser]
		name := map[bool]string{false: "crawler (no css/js)", true: "browser (loaded css/js)"}[browser]
		solved := len(g.waits)
		pct := func(n int) float64 { return 100 * float64(n) / float64(max(solved, 1)) }
		t.Logf("%s: %d IPs, %d blocked, %d solved; %.0f%% suspicious, %.0f%% elevated; %.0f JS core-seconds in total",
			name, g.ips, g.blocked, solved, pct(g.suspicious), pct(g.elevated), g.coreSeconds)
		if solved == 0 {
			continue
		}
		slices.Sort(g.waits)
		buckets := []struct {
			label string
			upTo  float64
		}{{"< 0.5 s", 0.5}, {"0.5-2 s", 2}, {"2-10 s", 10}, {"10-60 s", 60}, {"> 1 min", math.Inf(1)}}
		var line []string
		from := 0.0
		for _, b := range buckets {
			n := 0
			for _, w := range g.waits {
				if w >= from && w < b.upTo {
					n++
				}
			}
			line = append(line, fmt.Sprintf("%s %.0f%%", b.label, pct(n)))
			from = b.upTo
		}
		t.Logf("  expected wait: median %.2f s, p90 %.1f s, max %.0f s | %s", g.waits[solved/2], g.waits[solved*9/10], g.waits[solved-1], strings.Join(line, ", "))
	}
	t.Logf("browser solves expected to take over 1 s:")
	for _, k := range sortedKeys(slowPrints) {
		t.Logf("  %3d  %s", slowPrints[k], k)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
