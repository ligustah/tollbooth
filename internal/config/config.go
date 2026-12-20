// Package config loads tollbooth's configuration from environment variables.
package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Config is the complete runtime configuration.
type Config struct {
	Listen        string
	MetricsListen string
	LogLevel      slog.Level

	// Upstream is the proxied origin; nil means forward-auth only.
	Upstream     *url.URL
	PreserveHost bool

	// ClientIPHeader names the header carrying the client IP set by a trusted
	// front proxy. Empty means the TCP peer address is the client.
	ClientIPHeader string
	// ClientProtoHeader names the header in which the front proxy passes the
	// client's HTTP version, e.g. HTTP/2.0. It feeds the adaptive
	// fingerprint.
	ClientProtoHeader string
	IPv6Prefix        int

	Secret       []byte
	SecretRandom bool
	ChallengeTTL time.Duration
	PassTTL      time.Duration
	ReplayCap    int

	// Difficulty is the base; MaxDifficulty caps adaptive escalation, and
	// equal values turn escalation off.
	Difficulty      int
	MaxDifficulty   int
	AdaptiveMinRate int
	AdaptiveFactor  float64
	// RiskBits is added to the difficulty, up to MaxDifficulty, for each risk
	// signal a request shows. Risky clients always count in buckets of their
	// own; with 0, they pay only for their own load.
	RiskBits int

	// ReturningLimit is how many times per day one pass lineage may re-solve
	// at base difficulty after an IP change or expiry; 0 turns this off.
	ReturningLimit int
	ReturningGrace time.Duration

	CookieName   string
	CookieSecure bool
	// AuthRenew is how /.tollbooth/auth hands out a renewed pass: "redirect"
	// answers a GET or HEAD with a 307 back to the same URL carrying the
	// cookie; "cookie" sets it on the 200, for proxies that forward it.
	AuthRenew string

	BypassPath    *regexp.Regexp
	BypassCookies []CookieRule

	Bots       []BotRule
	VerifyBots bool
	// BotAllowance is how many requests per minute each bot rule without
	// DNS verification lets through; past it, that bot is challenged.
	BotAllowance int

	// BrowserChecks makes header contradictions a risk signal.
	BrowserChecks bool

	// Clients in RiskyCountries, RiskyASNs or RiskyCIDRs show a risk signal.
	GeoIPDBs       []string
	RiskyCountries []string
	RiskyASNs      []uint32
	RiskyCIDRs     []netip.Prefix

	SiteName     string
	TemplatePath string
	AssetsDir    string
}

// CookieRule lets a request through when cookie Name is present and, if
// Value is set, its value matches Value.
type CookieRule struct {
	Name  string
	Value *regexp.Regexp
}

// BotRule lets a request through when its User-Agent contains Match. When
// Domains is non-empty and bot verification is on, the client IP must also
// reverse-resolve to one of Domains and forward-resolve back to the IP.
type BotRule struct {
	Match   string
	Domains []string
}

// DefaultBots is the bot list used when TOLLBOOTH_BOTS is unset.
const DefaultBots = "Googlebot=googlebot.com|google.com, " +
	"Google-InspectionTool=googlebot.com|google.com, " +
	"bingbot=search.msn.com, " +
	"Applebot=applebot.apple.com, " +
	"YandexBot=yandex.ru|yandex.net|yandex.com, " +
	"DuckDuckBot, " +
	"Discordbot, TelegramBot, Twitterbot, Slackbot, facebookexternalhit, WhatsApp, " +
	"LinkedInBot, SkypeUriPreview, Mastodon/, Cardyb, redditbot, Pinterestbot, " +
	"vkShare, Synapse, ZulipURLPreview, Iframely, Embedly"

// FromEnv reads the configuration from the process environment.
func FromEnv() (*Config, error) {
	return Load(os.Getenv)
}

// Load reads the configuration through getenv.
func Load(getenv func(string) string) (*Config, error) {
	e := env{get: getenv}
	c := &Config{
		Listen:            e.str("TOLLBOOTH_LISTEN", ":8923"),
		MetricsListen:     e.str("TOLLBOOTH_METRICS_LISTEN", ""),
		PreserveHost:      e.bool("TOLLBOOTH_PRESERVE_HOST", true),
		ClientIPHeader:    e.str("TOLLBOOTH_CLIENT_IP_HEADER", ""),
		ClientProtoHeader: e.str("TOLLBOOTH_CLIENT_PROTO_HEADER", ""),
		IPv6Prefix:        e.int("TOLLBOOTH_IPV6_PREFIX", 64, 1, 128),
		Difficulty:        e.int("TOLLBOOTH_DIFFICULTY", 16, 1, 30),
		AdaptiveMinRate:   e.int("TOLLBOOTH_ADAPTIVE_MIN_RATE", 30, 1, 1_000_000),
		AdaptiveFactor:    e.float("TOLLBOOTH_ADAPTIVE_FACTOR", 4, 1.5, 1000),
		RiskBits:          e.int("TOLLBOOTH_RISK_BITS", 0, 0, 30),
		ReturningLimit:    e.int("TOLLBOOTH_RETURNING_LIMIT", 3, 0, 1000),
		ReturningGrace:    e.duration("TOLLBOOTH_RETURNING_GRACE", 30*24*time.Hour),
		ChallengeTTL:      e.duration("TOLLBOOTH_CHALLENGE_TTL", 30*time.Minute),
		PassTTL:           e.duration("TOLLBOOTH_PASS_TTL", 7*24*time.Hour),
		ReplayCap:         e.int("TOLLBOOTH_REPLAY_CAP", 200_000, 1000, 100_000_000),
		CookieName:        e.str("TOLLBOOTH_COOKIE_NAME", "tollbooth"),
		CookieSecure:      e.bool("TOLLBOOTH_COOKIE_SECURE", true),
		AuthRenew:         e.str("TOLLBOOTH_AUTH_RENEW", "redirect"),
		VerifyBots:        e.bool("TOLLBOOTH_VERIFY_BOTS", true),
		BotAllowance:      e.int("TOLLBOOTH_BOT_ALLOWANCE", 30, 0, 1_000_000),
		BrowserChecks:     e.bool("TOLLBOOTH_BROWSER_CHECKS", true),
		GeoIPDBs:          fields(e.str("TOLLBOOTH_GEOIP_DB", "")),
		SiteName:          e.str("TOLLBOOTH_SITE_NAME", ""),
		TemplatePath:      e.str("TOLLBOOTH_TEMPLATE", ""),
		AssetsDir:         e.str("TOLLBOOTH_ASSETS_DIR", ""),
	}

	if c.AuthRenew != "redirect" && c.AuthRenew != "cookie" {
		e.fail("TOLLBOOTH_AUTH_RENEW", errors.New(`must be "redirect" or "cookie"`))
	}

	if err := c.LogLevel.UnmarshalText([]byte(e.str("TOLLBOOTH_LOG_LEVEL", "info"))); err != nil {
		e.fail("TOLLBOOTH_LOG_LEVEL", err)
	}

	if u := e.str("TOLLBOOTH_UPSTREAM", ""); u != "" {
		parsed, err := url.Parse(u)
		if err == nil && (parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "") {
			err = errors.New("must be an absolute http(s) URL")
		}
		if err != nil {
			e.fail("TOLLBOOTH_UPSTREAM", err)
		}
		c.Upstream = parsed
	}

	c.Secret, c.SecretRandom = e.secret()

	if p := e.str("TOLLBOOTH_BYPASS_PATH", ""); p != "" {
		re, err := regexp.Compile(p)
		if err != nil {
			e.fail("TOLLBOOTH_BYPASS_PATH", err)
		}
		c.BypassPath = re
	}

	for _, f := range fields(e.str("TOLLBOOTH_BYPASS_COOKIES", "")) {
		name, pattern, hasPattern := strings.Cut(f, "=")
		rule := CookieRule{Name: name}
		if hasPattern {
			re, err := regexp.Compile(pattern)
			if err != nil {
				e.fail("TOLLBOOTH_BYPASS_COOKIES", err)
			}
			rule.Value = re
		}
		c.BypassCookies = append(c.BypassCookies, rule)
	}

	bots := DefaultBots
	if v, ok := e.lookup("TOLLBOOTH_BOTS"); ok {
		bots = v
	}
	for _, f := range list(bots) {
		match, domains, _ := strings.Cut(f, "=")
		rule := BotRule{Match: match}
		for d := range strings.SplitSeq(domains, "|") {
			if d = strings.Trim(strings.TrimSpace(d), "."); d != "" {
				rule.Domains = append(rule.Domains, strings.ToLower(d))
			}
		}
		c.Bots = append(c.Bots, rule)
	}

	for old, now := range map[string]string{
		"TOLLBOOTH_BLOCK_COUNTRIES": "TOLLBOOTH_RISKY_COUNTRIES",
		"TOLLBOOTH_BLOCK_ASNS":      "TOLLBOOTH_RISKY_ASNS",
		"TOLLBOOTH_BLOCK_CIDRS":     "TOLLBOOTH_RISKY_CIDRS",
		"TOLLBOOTH_SUSPICION_BITS":  "TOLLBOOTH_RISK_BITS",
	} {
		if _, ok := e.lookup(old); ok {
			e.fail(old, fmt.Errorf("replaced by %s, which raises the price instead of blocking", now))
		}
	}
	for _, cc := range list(e.str("TOLLBOOTH_RISKY_COUNTRIES", "")) {
		c.RiskyCountries = append(c.RiskyCountries, strings.ToUpper(cc))
	}
	for _, a := range list(e.str("TOLLBOOTH_RISKY_ASNS", "")) {
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(a), "AS"), 10, 32)
		if err != nil {
			e.fail("TOLLBOOTH_RISKY_ASNS", err)
		}
		c.RiskyASNs = append(c.RiskyASNs, uint32(n))
	}
	cidrs := list(e.str("TOLLBOOTH_RISKY_CIDRS", ""))
	if path, ok := e.lookup("TOLLBOOTH_RISKY_CIDRS_FILE"); ok {
		b, err := os.ReadFile(path)
		if err != nil {
			e.fail("TOLLBOOTH_RISKY_CIDRS_FILE", err)
		}
		for line := range strings.Lines(string(b)) {
			line, _, _ = strings.Cut(line, "#")
			cidrs = append(cidrs, list(strings.TrimSpace(line))...)
		}
	}
	for _, p := range cidrs {
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			addr, aerr := netip.ParseAddr(p)
			if aerr != nil {
				e.fail("TOLLBOOTH_RISKY_CIDRS", err)
				continue
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		c.RiskyCIDRs = append(c.RiskyCIDRs, prefix.Masked())
	}
	if (len(c.RiskyCountries) > 0 || len(c.RiskyASNs) > 0) && len(c.GeoIPDBs) == 0 {
		e.fail("TOLLBOOTH_GEOIP_DB", errors.New("required for TOLLBOOTH_RISKY_COUNTRIES and TOLLBOOTH_RISKY_ASNS"))
	}

	c.MaxDifficulty = e.int("TOLLBOOTH_MAX_DIFFICULTY", min(c.Difficulty+12, 30), c.Difficulty, 30)

	if c.ChallengeTTL <= 0 || c.PassTTL <= 0 || c.ReturningGrace < 0 {
		e.fail("TOLLBOOTH_*_TTL", errors.New("must be positive"))
	}
	if c.CookieName == "" || strings.ContainsAny(c.CookieName, " ;,=\t") {
		e.fail("TOLLBOOTH_COOKIE_NAME", errors.New("invalid cookie name"))
	}

	return c, errors.Join(e.errs...)
}

type env struct {
	get  func(string) string
	errs []error
}

func (e *env) lookup(key string) (string, bool) {
	v := strings.TrimSpace(e.get(key))
	return v, v != ""
}

func (e *env) fail(key string, err error) {
	e.errs = append(e.errs, fmt.Errorf("%s: %w", key, err))
}

func (e *env) str(key, def string) string {
	if v, ok := e.lookup(key); ok {
		return v
	}
	return def
}

func (e *env) bool(key string, def bool) bool {
	v, ok := e.lookup(key)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		e.fail(key, err)
	}
	return b
}

func (e *env) int(key string, def, lo, hi int) int {
	v, ok := e.lookup(key)
	if !ok {
		return def
	}
	n, err := strconv.Atoi(v)
	if err == nil && (n < lo || n > hi) {
		err = fmt.Errorf("must be between %d and %d", lo, hi)
	}
	if err != nil {
		e.fail(key, err)
	}
	return n
}

func (e *env) float(key string, def, lo, hi float64) float64 {
	v, ok := e.lookup(key)
	if !ok {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err == nil && (f < lo || f > hi) {
		err = fmt.Errorf("must be between %g and %g", lo, hi)
	}
	if err != nil {
		e.fail(key, err)
	}
	return f
}

func (e *env) duration(key string, def time.Duration) time.Duration {
	v, ok := e.lookup(key)
	if !ok {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		e.fail(key, err)
	}
	return d
}

func (e *env) secret() ([]byte, bool) {
	s, ok := e.lookup("TOLLBOOTH_SECRET")
	if path, fok := e.lookup("TOLLBOOTH_SECRET_FILE"); fok {
		if ok {
			e.fail("TOLLBOOTH_SECRET_FILE", errors.New("set either TOLLBOOTH_SECRET or TOLLBOOTH_SECRET_FILE"))
		}
		b, err := os.ReadFile(path)
		if err != nil {
			e.fail("TOLLBOOTH_SECRET_FILE", err)
		}
		s, ok = strings.TrimSpace(string(b)), true
	}
	if !ok {
		b := make([]byte, 32)
		rand.Read(b)
		return b, true
	}
	if len(s) < 32 {
		e.fail("TOLLBOOTH_SECRET", errors.New("must be at least 32 characters"))
	}
	return []byte(s), false
}

// list splits on commas and whitespace.
func list(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
}

// fields splits on whitespace only, for values that may contain commas.
func fields(s string) []string {
	return strings.Fields(s)
}
