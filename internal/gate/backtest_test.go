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
	"sort"
	"strings"
	"testing"
	"time"
)

// TestBacktest replays a Caddy JSON access log through the adaptive
// controller, assuming every gated client solves its challenge. It runs only
// when TOLLBOOTH_BACKTEST_LOG names the log file.
func TestBacktest(t *testing.T) {
	path := os.Getenv("TOLLBOOTH_BACKTEST_LOG")
	if path == "" {
		t.Skip("TOLLBOOTH_BACKTEST_LOG not set")
	}
	reqs := loadCaddyLog(t, path)
	for _, p := range []struct {
		minRate int
		factor  float64
	}{{30, 4}, {10, 4}, {60, 4}} {
		t.Run(fmt.Sprintf("minRate=%d,factor=%g", p.minRate, p.factor), func(t *testing.T) {
			backtest(t, reqs, 16, 28, p.minRate, p.factor)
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

func backtest(t *testing.T, reqs []logReq, base, maxD, minRate int, factor float64) {
	a := newAdaptive(base, maxD, minRate, factor, slog.New(slog.DiscardHandler))

	browserLike := map[string]bool{}
	for _, r := range reqs {
		if assetRE.MatchString(r.uri) {
			browserLike[ipKey(r.ip, 64)] = true
		}
	}

	type solve struct {
		class   string
		fp      string
		d       int
		browser bool
	}
	var solves []solve
	passes := map[string]bool{}
	gated := 0
	start := reqs[0].ts.Truncate(time.Minute)
	next := start.Add(time.Minute)
	prev := map[string]int{}
	var transitions []string

	for _, r := range reqs {
		for !r.ts.Before(next) {
			a.tick()
			for c, d := range a.levels() {
				if d != max(prev[c], base) {
					transitions = append(transitions, fmt.Sprintf("%s  %-16s %d -> %d", next.UTC().Format("15:04"), c, max(prev[c], base), d))
				}
				prev[c] = d
			}
			next = next.Add(time.Minute)
		}
		if bypassed(r.uri) || r.status == 403 || r.status == 429 {
			continue
		}
		gated++
		key := ipKey(r.ip, 64)
		if passes[key] {
			continue
		}
		passes[key] = true
		class, fp := uaClass(r.ua), fingerprint(r.header, r.proto)
		solves = append(solves, solve{class, fp, a.difficulty(class, fp), browserLike[key]})
		a.solved(class, bucketID(fp))
	}

	type tally struct {
		n, elevated, maxD int
		work              float64
	}
	byGroup := map[string]*tally{}
	byClass := map[string]*tally{}
	byPrint := map[string]*tally{}
	for _, s := range solves {
		if s.browser {
			if byPrint[s.fp] == nil {
				byPrint[s.fp] = &tally{}
			}
			byPrint[s.fp].n++
			byPrint[s.fp].work += math.Pow(2, float64(s.d-base))
		}
		g := "crawler (no css/js fetches)"
		if s.browser {
			g = "browser (fetched css/js)"
		}
		for _, mk := range []struct {
			m map[string]*tally
			k string
		}{{byGroup, g}, {byClass, s.class + map[bool]string{true: " (browser)", false: ""}[s.browser]}} {
			m, k := mk.m, mk.k
			if m[k] == nil {
				m[k] = &tally{}
			}
			m[k].n++
			m[k].work += math.Pow(2, float64(s.d-base))
			m[k].maxD = max(m[k].maxD, s.d)
			if s.d > base {
				m[k].elevated++
			}
		}
	}

	t.Logf("fingerprints tracked at end: %d, escalated: %v", len(a.prints), a.escalatedPrints())
	t.Logf("log span %s, %d requests, %d gated, %d solves (new IPs)", reqs[len(reqs)-1].ts.Sub(reqs[0].ts).Round(time.Minute), len(reqs), gated, len(solves))
	for _, k := range sortedKeys(byGroup) {
		v := byGroup[k]
		t.Logf("  %-32s %6d solves, %5.1f%% at elevated difficulty, avg work %.1fx base, max %d", k, v.n, 100*float64(v.elevated)/float64(v.n), v.work/float64(v.n), v.maxD)
	}
	t.Logf("by class:")
	for _, k := range sortedKeys(byClass) {
		v := byClass[k]
		t.Logf("  %-26s %6d solves, %5.1f%% elevated, avg work %.1fx, max %d", k, v.n, 100*float64(v.elevated)/float64(v.n), v.work/float64(v.n), v.maxD)
	}
	t.Logf("fingerprints of browser solves:")
	for _, k := range sortedKeys(byPrint) {
		t.Logf("  %4d solves, avg work %7.1fx  %s", byPrint[k].n, byPrint[k].work/float64(byPrint[k].n), k)
	}
	t.Logf("class difficulty changes (%d):", len(transitions))
	for i, tr := range transitions {
		if i == 40 {
			t.Logf("  … %d more", len(transitions)-40)
			break
		}
		t.Logf("  %s", tr)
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
