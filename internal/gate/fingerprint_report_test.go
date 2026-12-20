package gate

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

// TestFingerprintReport shows which request features separate crawler IPs
// from IPs that also load stylesheets or scripts. It runs only when
// TOLLBOOTH_BACKTEST_LOG names a Caddy JSON access log.
func TestFingerprintReport(t *testing.T) {
	path := os.Getenv("TOLLBOOTH_BACKTEST_LOG")
	if path == "" {
		t.Skip("TOLLBOOTH_BACKTEST_LOG not set")
	}
	reqs := loadCaddyLog(t, path)
	browserLike := map[string]bool{}
	for _, r := range reqs {
		if assetRE.MatchString(r.uri) {
			browserLike[ipKey(r.ip, 64)] = true
		}
	}
	features := map[string]func(r logReq) string{
		"proto": func(r logReq) string { return r.proto },
		"encoding+proto": func(r logReq) string {
			return r.proto + " " + r.header.Get("Accept-Encoding") + " sec-fetch=" + fmt.Sprint(r.header.Get("Sec-Fetch-Mode") != "")
		},
		"accept-encoding": func(r logReq) string { return r.header.Get("Accept-Encoding") },
		"accept-language": func(r logReq) string { return r.header.Get("Accept-Language") },
		"class":           func(r logReq) string { return uaClass(r.ua) },
		"has-cookie":      func(r logReq) string { return fmt.Sprint(r.header.Get("Cookie") != "") },
		"header-set": func(r logReq) string {
			var names []string
			for k := range r.header {
				if k != "Cookie" {
					names = append(names, k)
				}
			}
			sort.Strings(names)
			return strings.Join(names, ",")
		},
		"chrome-major": func(r logReq) string {
			if v := uaVersion(r.ua, "Chrome/"); v > 0 {
				return fmt.Sprint(v)
			}
			return "-"
		},
		"status": func(r logReq) string { return fmt.Sprint(r.status) },
	}
	for _, name := range sortedKeys(features) {
		f := features[name]
		counts := map[string]map[bool]int{}
		total := map[bool]int{}
		for _, r := range reqs {
			if bypassed(r.uri) {
				continue
			}
			b := browserLike[ipKey(r.ip, 64)]
			v := f(r)
			if counts[v] == nil {
				counts[v] = map[bool]int{}
			}
			counts[v][b]++
			total[b]++
		}
		keys := sortedKeys(counts)
		sort.SliceStable(keys, func(i, j int) bool {
			return counts[keys[i]][false]+counts[keys[i]][true] > counts[keys[j]][false]+counts[keys[j]][true]
		})
		t.Logf("== %s (crawler n=%d, browser-like n=%d)", name, total[false], total[true])
		for i, k := range keys {
			if i == 8 {
				t.Logf("   … %d more values", len(keys)-8)
				break
			}
			t.Logf("   crawler %5.1f%%  browser %5.1f%%  %.110s", 100*float64(counts[k][false])/float64(max(total[false], 1)),
				100*float64(counts[k][true])/float64(max(total[true], 1)), k)
		}
	}
}
