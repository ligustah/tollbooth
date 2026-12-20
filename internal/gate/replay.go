package gate

import (
	"sync"
	"time"
)

// replaySet remembers solved challenge seeds for at least one period, in two
// rotating generations so memory stays bounded by 2*capacity entries.
type replaySet struct {
	mu        sync.Mutex
	period    time.Duration
	capacity  int
	rotatedAt time.Time
	cur, prev map[string]struct{}
}

func newReplaySet(period time.Duration, capacity int) *replaySet {
	return &replaySet{
		period:   period,
		capacity: capacity,
		cur:      make(map[string]struct{}),
		prev:     make(map[string]struct{}),
	}
}

// add records seed and reports whether it was new. When the current
// generation is full it fails closed and reports false.
func (s *replaySet) add(seed string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.rotatedAt) >= s.period {
		s.prev, s.cur = s.cur, make(map[string]struct{}, len(s.cur))
		s.rotatedAt = now
	}
	if _, ok := s.cur[seed]; ok {
		return false
	}
	if _, ok := s.prev[seed]; ok {
		return false
	}
	if len(s.cur) >= s.capacity {
		return false
	}
	s.cur[seed] = struct{}{}
	return true
}

func (s *replaySet) size() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cur) + len(s.prev)
}
