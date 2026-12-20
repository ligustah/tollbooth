package gate

import (
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"
)

// uaClass buckets a user agent into a coarse browser/platform class. The set
// of classes is small and fixed, which bounds the per-class state.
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
	maxFingerprints   = 4096   // tracked fingerprint buckets
	fingerprintIdle   = 0.01   // baseline below which an idle bucket is dropped
)

// adaptive raises the difficulty for groups of clients that suddenly solve
// far more challenges than usual. It tracks two levels of buckets: browser
// classes (uaClass) and, within them, fingerprints (fingerprint).
//
// Each tick compares a bucket's new solves with max(minRate, factor*baseline),
// where baseline is a slow moving average of its past ticks. Above it the
// bucket goes up by log2(solves/threshold) bits (at least one); after
// adaptiveQuietTick ticks below half of it, down one bit. Baselines only learn
// while a bucket is not escalated, and each sample is clamped, so an attack
// cannot quickly teach them to accept it.
//
// Fingerprints are evaluated first. Solves in an escalated fingerprint do not
// count towards its class, so a crawler with one stable fingerprint only
// raises the price for that fingerprint, while one that spreads over many
// fingerprints raises it for the whole class.
type adaptive struct {
	base, max int
	minRate   float64
	factor    float64
	alpha     float64
	log       *slog.Logger

	mu      sync.Mutex
	classes map[string]*bucket
	prints  map[string]*bucket
	labels  map[string]string
}

type bucket struct {
	class    string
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
		classes: make(map[string]*bucket),
		prints:  make(map[string]*bucket),
		labels:  make(map[string]string),
	}
}

// difficulty is the current difficulty for a client in class whose
// fingerprint is fp. It also remembers fp's readable form for logs.
func (a *adaptive) difficulty(class, fp string) int {
	id := bucketID(fp)
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.labels[id]; !ok {
		if len(a.labels) >= maxFingerprints {
			clear(a.labels)
		}
		a.labels[id] = fp
	}
	level := 0
	if b := a.classes[class]; b != nil {
		level = b.level
	}
	if b := a.prints[id]; b != nil {
		level = max(level, b.level)
	}
	return min(a.base+level, a.max)
}

// solved records a first-time visitor's solve of a challenge issued for
// class and fingerprint bucket id.
func (a *adaptive) solved(class, id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if b := a.classes[class]; b != nil {
		b.solves++
	} else if len(a.classes) < maxFingerprints {
		a.classes[class] = &bucket{class: class, solves: 1}
	}
	if b := a.prints[id]; b != nil {
		b.solves++
	} else if len(a.prints) < maxFingerprints {
		a.prints[id] = &bucket{class: class, solves: 1}
	}
}

// tick closes one measurement interval.
func (a *adaptive) tick() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.max <= a.base {
		return
	}
	residual := make(map[string]int, len(a.classes))
	for c, b := range a.classes {
		residual[c] = b.solves
	}
	for id, b := range a.prints {
		solves := b.solves
		a.step("fingerprint", a.labels[id], b)
		if b.level > 0 {
			residual[b.class] -= solves
		} else if solves == 0 && b.baseline < fingerprintIdle {
			delete(a.prints, id)
		}
	}
	for c, b := range a.classes {
		b.solves = residual[c]
		a.step("class", c, b)
	}
}

func (a *adaptive) step(kind, name string, b *bucket) {
	rate := float64(b.solves)
	limit := max(a.minRate, a.factor*b.baseline)
	b.solves = 0
	before := b.level
	switch {
	case rate > limit:
		b.level = min(b.level+max(1, int(math.Log2(rate/limit))), a.max-a.base)
		b.quiet = 0
	case rate <= limit/2 && b.level > 0:
		if b.quiet++; b.quiet >= adaptiveQuietTick {
			b.level--
			b.quiet = 0
		}
	default:
		b.quiet = 0
	}
	if b.level == 0 && before == 0 {
		b.baseline += a.alpha * (min(rate, baselineMaxGrowth*max(b.baseline, a.minRate/a.factor)) - b.baseline)
	}
	if b.level != before {
		a.log.Info("difficulty", kind, name, "difficulty", a.base+b.level,
			"solves_per_min", rate, "threshold", limit, "baseline", math.Round(b.baseline*10)/10)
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
	for c, b := range a.classes {
		out[c] = a.base + b.level
	}
	return out
}

// escalatedPrints counts fingerprints above the base difficulty.
func (a *adaptive) escalatedPrints() float64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, b := range a.prints {
		if b.level > 0 {
			n++
		}
	}
	return float64(n)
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
