package gate

import (
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"
)

func chromeHeaders(major int) http.Header {
	v := strconv.Itoa(major)
	return http.Header{
		"User-Agent":         {"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + v + ".0.0.0 Safari/537.36"},
		"Accept-Encoding":    {"gzip, deflate, br, zstd"},
		"Sec-Fetch-Mode":     {"navigate"},
		"Sec-Ch-Ua":          {`"Chromium";v="` + v + `", "Google Chrome";v="` + v + `", "Not?A_Brand";v="99"`},
		"Sec-Ch-Ua-Mobile":   {"?0"},
		"Sec-Ch-Ua-Platform": {`"Windows"`},
	}
}

func TestCurrentChrome(t *testing.T) {
	if got := currentChrome(time.Date(2025, 6, 24, 0, 0, 0, 0, time.UTC)); got != 138 {
		t.Errorf("anchor: %d", got)
	}
	if got := currentChrome(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)); got < 155 || got > 160 {
		t.Errorf("December 2026: %d", got)
	}
}

func TestSuspicion(t *testing.T) {
	now := time.Now()
	current := currentChrome(now)
	for _, tc := range []struct {
		name  string
		h     http.Header
		proto string
		https bool
		want  []string
	}{
		{"real chrome", chromeHeaders(current), "HTTP/2.0", true, nil},
		{"unknown protocol", chromeHeaders(current), "", true, nil},
		{"plain http", func() http.Header { h := chromeHeaders(10); h.Set("Accept-Encoding", "gzip"); return h }(), "HTTP/1.1", false, nil},
		{"crawler", func() http.Header {
			h := chromeHeaders(current - 20)
			h.Set("Accept-Encoding", "gzip")
			h.Del("Sec-Ch-Ua-Mobile")
			return h
		}(), "HTTP/1.1", true, []string{"no-brotli", "http1", "outdated-chrome", "partial-client-hints"}},
		{"slightly old chrome", chromeHeaders(current - 5), "HTTP/2.0", true, nil},
		{"curl", http.Header{"User-Agent": {"curl/8.0"}}, "HTTP/1.1", true, nil},
		{"firefox without brotli", http.Header{
			"User-Agent":      {"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"},
			"Accept-Encoding": {"gzip, deflate"},
		}, "HTTP/2.0", true, []string{"no-brotli"}},
	} {
		if got := suspicion(tc.h, tc.proto, tc.https, now); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSuspicionDifficulty(t *testing.T) {
	g := newTestGate(t, map[string]string{"TOLLBOOTH_DIFFICULTY": "12", "TOLLBOOTH_RISK_BITS": "4", "TOLLBOOTH_CLIENT_PROTO_HEADER": "X-Client-Proto"})
	page := func(mod func(http.Header)) string {
		h := chromeHeaders(currentChrome(time.Now()))
		h.Set("X-Forwarded-Proto", "https")
		h.Set("X-Client-Proto", "HTTP/2.0")
		mod(h)
		w := do(g, http.MethodGet, "/", nil, func(r *http.Request) {
			for k, v := range h {
				r.Header[k] = v
			}
		})
		if w.Code != http.StatusPaymentRequired {
			t.Fatalf("status %d", w.Code)
		}
		return w.Body.String()
	}

	if d := difficultyOf(t, page(func(http.Header) {})); d != "12" {
		t.Errorf("real chrome: difficulty %s, want 12", d)
	}
	body := page(func(h http.Header) {
		h.Set("Accept-Encoding", "gzip")
		h.Set("X-Client-Proto", "HTTP/1.1")
	})
	if d := difficultyOf(t, body); d != "20" {
		t.Errorf("two signals: difficulty %s, want 20", d)
	}
	if containsNotice(body) {
		t.Error("risk alone shows the under-attack notice")
	}
}

func TestRiskyLoadStaysApart(t *testing.T) {
	a := newAdaptive(16, 28, 30, 4, slog.New(slog.DiscardHandler))
	class, fp := withRisk("chrome-windows", realFP, []string{"chrome-version-mismatch"})
	solveN(a, class, fp, 1000)
	a.tick()
	if d := a.difficulty(class, fp); d == 16 {
		t.Error("risky flood not escalated")
	}
	if d := a.difficulty("chrome-windows", realFP); d != 16 {
		t.Errorf("clean clients with the same headers at %d", d)
	}
}
