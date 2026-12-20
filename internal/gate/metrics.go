package gate

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
)

// metrics is a minimal Prometheus text-format counter set.
type metrics struct {
	mu       sync.RWMutex
	counters map[[2]string]*atomic.Uint64
	gauges   map[string]func() float64
}

func newMetrics() *metrics {
	return &metrics{counters: make(map[[2]string]*atomic.Uint64), gauges: make(map[string]func() float64)}
}

// inc increments tollbooth_requests_total{decision, reason}.
func (m *metrics) inc(decision, reason string) {
	k := [2]string{decision, reason}
	m.mu.RLock()
	c := m.counters[k]
	m.mu.RUnlock()
	if c == nil {
		m.mu.Lock()
		if c = m.counters[k]; c == nil {
			c = new(atomic.Uint64)
			m.counters[k] = c
		}
		m.mu.Unlock()
	}
	c.Add(1)
}

func (m *metrics) gauge(name string, f func() float64) {
	m.mu.Lock()
	m.gauges[name] = f
	m.mu.Unlock()
}

// ServeHTTP writes the metrics in Prometheus text format.
func (m *metrics) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	m.write(w)
}

func (m *metrics) write(w io.Writer) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	keys := make([][2]string, 0, len(m.counters))
	for k := range m.counters {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i][0] != keys[j][0] {
			return keys[i][0] < keys[j][0]
		}
		return keys[i][1] < keys[j][1]
	})
	fmt.Fprintln(w, "# TYPE tollbooth_requests_total counter")
	for _, k := range keys {
		fmt.Fprintf(w, "tollbooth_requests_total{decision=%q,reason=%q} %d\n", k[0], k[1], m.counters[k].Load())
	}
	names := make([]string, 0, len(m.gauges))
	for n := range m.gauges {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(w, "# TYPE %s gauge\n%s %g\n", n, n, m.gauges[n]())
	}
}
