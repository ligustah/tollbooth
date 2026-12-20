package gate

import (
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"
)

// uaClass buckets a user agent into a coarse browser/platform class. The set
// of classes is small and fixed, which bounds the adaptive state.
func uaClass(ua string) string {
	family := "other"
	switch {
	case strings.Contains(ua, "Firefox/") || strings.Contains(ua, "FxiOS/"):
		family = "firefox"
	case strings.Contains(ua, "Chrome/") || strings.Contains(ua, "CriOS/"):
		family = "chrome"
	case strings.Contains(ua, "Safari/"):
		family = "safari"
	}
	platform := "other"
	switch {
	case strings.Contains(ua, "Android"):
		platform = "android"
	case strings.Contains(ua, "iPhone"), strings.Contains(ua, "iPad"), strings.Contains(ua, "iPod"):
		platform = "ios"
	case strings.Contains(ua, "Windows"):
		platform = "windows"
	case strings.Contains(ua, "Macintosh"):
		platform = "mac"
	case strings.Contains(ua, "Linux"), strings.Contains(ua, "X11"), strings.Contains(ua, "CrOS"):
		platform = "linux"
	}
	return family + "-" + platform
}

// Adaptive controller tuning, per one-minute tick.
const (
	adaptiveTick      = time.Minute
	adaptiveQuietTick = 5      // quiet ticks before stepping down
	baselineHalfLife  = 6 * 60 // ticks
	baselineMaxGrowth = 2.0    // baseline input is clamped to this multiple
)

// adaptive raises the difficulty of a browser class while it solves far more
// challenges than usual. Each tick compares the class's new solves with
// max(minRate, factor*baseline), where baseline is a slow moving average of
// past ticks: above it the class goes up one bit, and after adaptiveQuietTick
// ticks below half of it, down one bit. The baseline only learns while the
// class is not escalated, and each sample is clamped, so an attack cannot
// quickly teach it to accept the attack.
type adaptive struct {
	base, max int
	minRate   float64
	factor    float64
	alpha     float64
	log       *slog.Logger

	mu      sync.Mutex
	classes map[string]*classState
}

type classState struct {
	solves   int
	level    int
	baseline float64
	quiet    int
}

func newAdaptive(base, max, minRate int, factor float64, log *slog.Logger) *adaptive {
	return &adaptive{
		base:    base,
		max:     max,
		minRate: float64(minRate),
		factor:  factor,
		alpha:   1 - math.Pow(2, -1.0/baselineHalfLife),
		log:     log,
		classes: make(map[string]*classState),
	}
}

func (a *adaptive) state(class string) *classState {
	s := a.classes[class]
	if s == nil {
		s = &classState{}
		a.classes[class] = s
	}
	return s
}

// difficulty is the current difficulty for class.
func (a *adaptive) difficulty(class string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s := a.classes[class]; s != nil {
		return min(a.base+s.level, a.max)
	}
	return a.base
}

// solved records a first-time visitor's solved challenge.
func (a *adaptive) solved(class string) {
	a.mu.Lock()
	a.state(class).solves++
	a.mu.Unlock()
}

func (a *adaptive) threshold(s *classState) float64 {
	return max(a.minRate, a.factor*s.baseline)
}

// tick closes one measurement interval.
func (a *adaptive) tick() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.max <= a.base {
		return
	}
	for class, s := range a.classes {
		rate, limit := float64(s.solves), a.threshold(s)
		s.solves = 0
		before := s.level
		switch {
		case rate > limit:
			s.level = min(s.level+1, a.max-a.base)
			s.quiet = 0
		case rate <= limit/2 && s.level > 0:
			if s.quiet++; s.quiet >= adaptiveQuietTick {
				s.level--
				s.quiet = 0
			}
		default:
			s.quiet = 0
		}
		if s.level == 0 && before == 0 {
			s.baseline += a.alpha * (min(rate, baselineMaxGrowth*max(s.baseline, a.minRate/a.factor)) - s.baseline)
		}
		if s.level != before {
			a.log.Info("difficulty", "class", class, "difficulty", a.base+s.level,
				"solves_per_min", rate, "threshold", limit, "baseline", math.Round(s.baseline*10)/10)
		}
	}
}

func (a *adaptive) run(stop <-chan struct{}) {
	t := time.NewTicker(adaptiveTick)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			a.tick()
		case <-stop:
			return
		}
	}
}

// levels reports the difficulty of every class seen.
func (a *adaptive) levels() map[string]int {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[string]int, len(a.classes))
	for c, s := range a.classes {
		out[c] = a.base + s.level
	}
	return out
}

// redemptions limits how often one pass lineage may re-solve at the
// returning-visitor discount, per window. Memory is capped; when full, it
// fails closed and grants no discount.
type redemptions struct {
	limit  int
	window time.Duration
	cap    int

	mu sync.Mutex
	m  map[string]*redemption
}

type redemption struct {
	n     int
	start time.Time
}

const redemptionCap = 200_000

func newRedemptions(limit int, window time.Duration) *redemptions {
	return &redemptions{limit: limit, window: window, cap: redemptionCap, m: make(map[string]*redemption)}
}

func (r *redemptions) entry(lineage string, now time.Time, create bool) *redemption {
	e := r.m[lineage]
	if e != nil && now.Sub(e.start) >= r.window {
		delete(r.m, lineage)
		e = nil
	}
	if e != nil || !create {
		return e
	}
	if len(r.m) >= r.cap {
		for k, v := range r.m {
			if now.Sub(v.start) >= r.window {
				delete(r.m, k)
			}
		}
		if len(r.m) >= r.cap {
			return nil
		}
	}
	e = &redemption{start: now}
	r.m[lineage] = e
	return e
}

// available reports whether lineage has a discount left.
func (r *redemptions) available(lineage string, now time.Time) bool {
	if r.limit == 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.entry(lineage, now, false)
	return e == nil && len(r.m) < r.cap || e != nil && e.n < r.limit
}

// take uses up one discount and reports whether one was left.
func (r *redemptions) take(lineage string, now time.Time) bool {
	if r.limit == 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.entry(lineage, now, true)
	if e == nil || e.n >= r.limit {
		return false
	}
	e.n++
	return true
}
