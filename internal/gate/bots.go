package gate

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ligustah/tollbooth/internal/config"
)

// resolver is the subset of *net.Resolver used for bot verification.
type resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// botVerifier checks a claimed crawler by reverse DNS of its IP followed by a
// forward lookup that must lead back to the same IP. Results are cached, and
// concurrent lookups are capped so a flood of fake bot user agents cannot pile
// up DNS work; when the cap is hit the client is treated as unverified.
type botVerifier struct {
	rules    []config.BotRule
	verify   bool
	resolver resolver
	slots    chan struct{}

	mu    sync.Mutex
	cache map[string]botCacheEntry
}

type botCacheEntry struct {
	ok      bool
	expires time.Time
}

const (
	botCacheMax      = 20_000
	botCacheTTL      = time.Hour
	botCacheNegTTL   = 10 * time.Minute
	botLookupTimeout = 3 * time.Second
)

func newBotVerifier(rules []config.BotRule, verify bool) *botVerifier {
	return &botVerifier{
		rules:    rules,
		verify:   verify,
		resolver: net.DefaultResolver,
		slots:    make(chan struct{}, 32),
		cache:    make(map[string]botCacheEntry),
	}
}

// check returns the matching rule's name, or "" if the user agent claims no
// known bot, and whether the claim holds.
func (b *botVerifier) check(ctx context.Context, ua string, ip netip.Addr) (string, bool) {
	for _, r := range b.rules {
		if !strings.Contains(ua, r.Match) {
			continue
		}
		if !b.verify || len(r.Domains) == 0 {
			return r.Match, true
		}
		return r.Match, b.verified(ctx, r, ip)
	}
	return "", false
}

func (b *botVerifier) verified(ctx context.Context, r config.BotRule, ip netip.Addr) bool {
	key := r.Match + "|" + ip.String()
	now := time.Now()
	b.mu.Lock()
	e, hit := b.cache[key]
	b.mu.Unlock()
	if hit && now.Before(e.expires) {
		return e.ok
	}

	select {
	case b.slots <- struct{}{}:
	default:
		return false
	}
	ok := b.lookup(ctx, r.Domains, ip)
	<-b.slots

	ttl := botCacheNegTTL
	if ok {
		ttl = botCacheTTL
	}
	b.mu.Lock()
	if len(b.cache) >= botCacheMax {
		for k, v := range b.cache {
			if now.After(v.expires) {
				delete(b.cache, k)
			}
		}
		if len(b.cache) >= botCacheMax {
			clear(b.cache)
		}
	}
	b.cache[key] = botCacheEntry{ok: ok, expires: now.Add(ttl)}
	b.mu.Unlock()
	return ok
}

func (b *botVerifier) lookup(ctx context.Context, domains []string, ip netip.Addr) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), botLookupTimeout)
	defer cancel()
	names, err := b.resolver.LookupAddr(ctx, ip.String())
	if err != nil {
		return false
	}
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if !hasDomainSuffix(name, domains) {
			continue
		}
		addrs, err := b.resolver.LookupNetIP(ctx, "ip", name)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(addrs, func(a netip.Addr) bool { return a.Unmap() == ip }) {
			return true
		}
	}
	return false
}

func hasDomainSuffix(name string, domains []string) bool {
	for _, d := range domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}
