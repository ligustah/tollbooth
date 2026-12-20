// Package gate decides which requests may reach the upstream and serves the
// proof-of-work challenge to the rest.
package gate

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ligustah/tollbooth/internal/config"
)

// Prefix is the path namespace of tollbooth's own endpoints. The front proxy
// must route it to tollbooth without gating it.
const Prefix = "/.tollbooth/"

// Decisions.
const (
	decAllow     = "allow"
	decChallenge = "challenge"
)

// Gate is an http.Handler. Paths under Prefix are tollbooth's own endpoints,
// including the forward-auth endpoint Prefix+"auth"; other requests are
// gated and, if allowed, passed to the upstream handler.
type Gate struct {
	cfg         *config.Config
	log         *slog.Logger
	upstream    http.Handler
	signer      *signer
	replay      *replaySet
	bots        *botVerifier
	geo         *geoList
	pages       *pages
	metrics     *metrics
	adaptive    *adaptive
	redemptions *redemptions
	// renewed holds passes just renewed by redirect, so a browser that
	// drops the cookie is let through instead of redirected in a loop.
	renewed *replaySet
	assets  http.Handler
	now     func() time.Time
	stop    chan struct{}
}

// New builds a Gate. upstream may be nil for forward-auth-only use, in which
// case gated paths answer 404. Call Close when done.
func New(cfg *config.Config, log *slog.Logger, upstream http.Handler) (*Gate, error) {
	geo, err := newGeoList(cfg)
	if err != nil {
		return nil, err
	}
	pages, err := newPages(cfg.SiteName, cfg.TemplatePath)
	if err != nil {
		geo.close()
		return nil, err
	}
	g := &Gate{
		cfg:         cfg,
		log:         log,
		upstream:    upstream,
		signer:      newSigner(cfg.Secret),
		replay:      newReplaySet(cfg.ChallengeTTL+time.Minute, cfg.ReplayCap),
		bots:        newBotVerifier(cfg.Bots, cfg.VerifyBots, cfg.BotAllowance),
		geo:         geo,
		pages:       pages,
		metrics:     newMetrics(),
		adaptive:    newAdaptive(cfg.Difficulty, cfg.MaxDifficulty, cfg.AdaptiveMinRate, cfg.AdaptiveFactor, log),
		redemptions: newRedemptions(cfg.ReturningLimit, 24*time.Hour),
		renewed:     newReplaySet(time.Minute, 100_000),
		now:         time.Now,
		stop:        make(chan struct{}),
	}
	go g.adaptive.run(g.stop)
	g.metrics.gauge("tollbooth_replay_entries", func() float64 { return float64(g.replay.size()) })
	g.metrics.gaugeVec("tollbooth_difficulty", "class", g.adaptive.levels)
	g.metrics.gauge("tollbooth_escalated_fingerprints", g.adaptive.escalatedPrints)
	if cfg.AssetsDir != "" {
		files := http.FileServer(http.Dir(cfg.AssetsDir))
		g.assets = http.StripPrefix(Prefix+"assets", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/") {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Cache-Control", "public, max-age=86400")
			files.ServeHTTP(w, r)
		}))
	}
	return g, nil
}

// Close stops background work and releases the GeoIP databases.
func (g *Gate) Close() {
	close(g.stop)
	g.geo.close()
}

// Metrics serves Prometheus metrics.
func (g *Gate) Metrics() http.Handler { return g.metrics }

// request is the view of a request the gate decides on. In forward-auth mode
// method and uri describe the original request, not the auth subrequest.
type request struct {
	r      *http.Request
	method string
	uri    string
	ip     netip.Addr
	key    string
	https  bool
	// proto is the client's HTTP version, or "" if unknown behind a proxy.
	proto string
}

func (g *Gate) newRequest(r *http.Request, method, uri string) *request {
	ip := ClientIP(r, g.cfg.ClientIPHeader)
	proxied := g.cfg.ClientIPHeader != ""
	https := r.TLS != nil || proxied && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	proto := r.Proto
	if proxied {
		proto = ""
		if g.cfg.ClientProtoHeader != "" {
			proto = r.Header.Get(g.cfg.ClientProtoHeader)
		}
	}
	return &request{r: r, method: method, uri: uri, ip: ip, key: ipKey(ip, g.cfg.IPv6Prefix), https: https, proto: proto}
}

// fingerprint is req's adaptive fingerprint bucket.
func (g *Gate) fingerprint(req *request) string {
	return fingerprint(req.r.Header, req.proto,
		http.CanonicalHeaderKey(g.cfg.ClientIPHeader), http.CanonicalHeaderKey(g.cfg.ClientProtoHeader))
}

type verdict struct {
	decision string
	reason   string
	// lineage is set when challenging a returning visitor, and when
	// allowing one whose pass is due for renewal.
	lineage string
	renew   bool
}

func (g *Gate) evaluate(req *request) verdict {
	r := req.r
	if g.cfg.BypassPath != nil && g.cfg.BypassPath.MatchString(req.uri) {
		return verdict{decision: decAllow, reason: "path"}
	}
	bot, verified := g.bots.check(r.Context(), r.UserAgent(), req.ip, g.now())
	if verified {
		return verdict{decision: decAllow, reason: "bot:" + bot}
	}
	for _, rule := range g.cfg.BypassCookies {
		if c, err := r.Cookie(rule.Name); err == nil && (rule.Value == nil || rule.Value.MatchString(c.Value)) {
			return verdict{decision: decAllow, reason: "cookie:" + rule.Name}
		}
	}
	p, err := g.checkPass(req)
	switch {
	case err == nil && p.expires.Sub(g.now()) < g.cfg.PassTTL/2:
		return verdict{decision: decAllow, reason: "token-renewed", lineage: p.lineage, renew: true}
	case err == nil:
		return verdict{decision: decAllow, reason: "token"}
	case bot != "":
		return verdict{decision: decChallenge, reason: "unverified-bot:" + bot}
	}
	v := verdict{decision: decChallenge, reason: err.Error()}
	if (err == errIPChanged || err == errExpired) && g.now().Before(p.expires.Add(g.cfg.ReturningGrace)) {
		v.lineage = p.lineage
	}
	return v
}

var errNoToken = errors.New("no-token")

func (g *Gate) checkPass(req *request) (pass, error) {
	c, err := req.r.Cookie(g.cfg.CookieName)
	if err != nil {
		return pass{}, errNoToken
	}
	return g.signer.checkPass(c.Value, req.key, g.now())
}

// ServeHTTP implements http.Handler.
func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, Prefix) {
		g.serveOwn(w, r)
		return
	}
	if g.upstream == nil {
		http.NotFound(w, r)
		return
	}
	req := g.newRequest(r, r.Method, r.URL.RequestURI())
	v := g.evaluate(req)
	if v.decision != decAllow {
		g.deny(w, req, v)
		return
	}
	g.record(req, v)
	if v.renew {
		http.SetCookie(w, g.passCookie(req, v.lineage, g.now()))
	}
	g.upstream.ServeHTTP(w, r)
}

func (g *Gate) serveOwn(w http.ResponseWriter, r *http.Request) {
	switch path := strings.TrimPrefix(r.URL.Path, Prefix); {
	case path == "auth":
		g.serveAuth(w, r)
	case path == "verify":
		g.serveVerify(w, r)
	case path == "check":
		g.serveCheck(w, r)
	case path == "healthz":
		plain(w, http.StatusOK, "ok")
	case path == "static/challenge.js":
		h := w.Header()
		h.Set("Content-Type", "text/javascript; charset=utf-8")
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
		h.Set("Content-Length", strconv.Itoa(len(challengeJS)))
		w.Write(challengeJS)
	case strings.HasPrefix(path, "assets/") && g.assets != nil:
		g.assets.ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

// serveAuth is the forward-auth endpoint: 200 lets the original request
// through; any other response is meant to be returned to the client as is.
func (g *Gate) serveAuth(w http.ResponseWriter, r *http.Request) {
	method := r.Header.Get("X-Forwarded-Method")
	if method == "" {
		method = http.MethodGet
	}
	uri := r.Header.Get("X-Forwarded-Uri")
	if uri == "" {
		uri = "/"
	}
	req := g.newRequest(r, method, uri)
	v := g.evaluate(req)
	if v.decision != decAllow {
		g.deny(w, req, v)
		return
	}
	g.record(req, v)
	if v.renew {
		now := g.now()
		http.SetCookie(w, g.passCookie(req, v.lineage, now))
		if g.renewByRedirect(req, now) {
			noStore(w.Header())
			w.Header().Set("Location", req.uri)
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

func (g *Gate) deny(w http.ResponseWriter, req *request, v verdict) {
	if req.method == http.MethodOptions {
		g.record(req, v)
		plain(w, http.StatusForbidden, "Forbidden")
		return
	}
	mode := "challenge"
	if req.method != http.MethodGet && req.method != http.MethodHead {
		mode = "resubmit"
	}
	now := g.now()
	signals := g.risk(req, v, now)
	class, fp := withRisk(uaClass(req.r.UserAgent()), g.fingerprint(req), signals)
	attack := g.adaptive.difficulty(class, fp)
	lineage, difficulty := noLineage, min(attack+len(signals)*g.cfg.RiskBits, g.cfg.MaxDifficulty)
	if v.lineage != "" && g.redemptions.available(v.lineage, now) {
		lineage, difficulty, signals = v.lineage, g.cfg.Difficulty, nil
	}
	g.record(req, v, "difficulty", difficulty, "risk", strings.Join(signals, ","))
	token := g.signer.newChallenge(req.key, difficulty, lineage, class, bucketID(fp), now)
	d := g.pages.data(mode, token)
	d.UnderAttack = lineage == noLineage && attack > g.cfg.Difficulty
	if err := g.pages.render(w, http.StatusPaymentRequired, d); err != nil && !errors.Is(err, context.Canceled) {
		g.log.Debug("render", "err", err)
	}
}

// risk lists req's risk signals: traits real browsers rarely show.
func (g *Gate) risk(req *request, v verdict, now time.Time) []string {
	signals := suspicion(req.r.Header, req.proto, req.https, now)
	if g.cfg.BrowserChecks {
		if reason := fakeBrowser(req.r.Header, req.https); reason != "" {
			signals = append(signals, reason)
		}
	}
	if reason := g.geo.match(req.ip); reason != "" {
		signals = append(signals, reason)
	}
	if strings.HasPrefix(v.reason, "unverified-bot:") {
		signals = append(signals, "unverified-bot")
	}
	return signals
}

func (g *Gate) serveVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		plain(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		plain(w, http.StatusBadRequest, "bad request")
		return
	}
	req := g.newRequest(r, r.Method, r.URL.RequestURI())
	now := g.now()
	ch, err := g.signer.parseChallenge(r.PostForm.Get("t"), req.key, g.cfg.ChallengeTTL, now)
	if err == nil && !checkWork(ch.seed, r.PostForm.Get("n"), ch.difficulty) {
		err = errWork
	}
	if err == nil && !g.replay.add(ch.seed, now) {
		err = errReplay
	}
	returning := err == nil && ch.lineage != noLineage
	if returning && !g.redemptions.take(ch.lineage, now) {
		err = errReturningUsed
	}
	solveMS, _ := strconv.Atoi(r.PostForm.Get("ms"))
	if err != nil {
		g.metrics.inc("verify-fail", err.Error())
		g.log.Info("verify-fail", g.attrs(req, err.Error())...)
		status := http.StatusForbidden
		if err == errExpired || err == errReturningUsed {
			status = http.StatusConflict // the page should fetch a fresh challenge
		}
		plain(w, status, err.Error())
		return
	}

	lineage, kind := ch.lineage, "returning"
	if !returning {
		lineage, kind = newLineage(), "new"
		g.adaptive.solved(ch.class, ch.bucket)
	}
	http.SetCookie(w, g.passCookie(req, lineage, now))
	noStore(w.Header())
	g.metrics.inc("verify-ok", kind)
	g.log.Info("verify-ok", append(g.attrs(req, kind), "class", ch.class, "difficulty", ch.difficulty, "solve_ms", solveMS)...)
	w.WriteHeader(http.StatusNoContent)
}

// renewByRedirect reports whether a renewed pass should reach the client on a
// redirect back to the same URL. Only GET and HEAD are redirected, a request
// URI that could leave the site never is, and each old pass only once.
func (g *Gate) renewByRedirect(req *request, now time.Time) bool {
	if g.cfg.AuthRenew != "redirect" || (req.method != http.MethodGet && req.method != http.MethodHead) {
		return false
	}
	if !strings.HasPrefix(req.uri, "/") || strings.HasPrefix(req.uri, "//") || strings.HasPrefix(req.uri, "/\\") {
		return false
	}
	old, err := req.r.Cookie(g.cfg.CookieName)
	return err == nil && g.renewed.add(old.Value, now)
}

func (g *Gate) passCookie(req *request, lineage string, now time.Time) *http.Cookie {
	maxAge := g.cfg.PassTTL
	if g.cfg.ReturningLimit > 0 {
		maxAge += g.cfg.ReturningGrace
	}
	return &http.Cookie{
		Name:     g.cfg.CookieName,
		Value:    g.signer.newPass(req.key, lineage, now.Add(g.cfg.PassTTL)),
		Path:     "/",
		MaxAge:   int(maxAge.Seconds()),
		HttpOnly: true,
		Secure:   g.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	}
}

// serveCheck answers 204 if the request carries a valid pass, letting the
// challenge page detect browsers that drop the cookie.
func (g *Gate) serveCheck(w http.ResponseWriter, r *http.Request) {
	noStore(w.Header())
	if _, err := g.checkPass(g.newRequest(r, r.Method, r.URL.RequestURI())); err != nil {
		plain(w, http.StatusForbidden, "no valid pass")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (g *Gate) record(req *request, v verdict, extra ...any) {
	g.metrics.inc(v.decision, metricReason(v.reason))
	level := slog.LevelInfo
	if v.decision == decAllow && !strings.HasPrefix(v.reason, "bot:") {
		level = slog.LevelDebug
	}
	if g.log.Enabled(req.r.Context(), level) {
		g.log.Log(req.r.Context(), level, v.decision, append(g.attrs(req, v.reason), extra...)...)
	}
}

// metricReason keeps label cardinality bounded.
func metricReason(reason string) string {
	if strings.HasPrefix(reason, "cidr:") {
		return "cidr"
	}
	return reason
}

func (g *Gate) attrs(req *request, reason string) []any {
	r := req.r
	host := r.Host
	if fh := r.Header.Get("X-Forwarded-Host"); fh != "" && g.cfg.ClientIPHeader != "" {
		host = fh
	}
	return []any{
		"reason", reason,
		"ip", req.ip.String(),
		"method", req.method,
		"host", host,
		"uri", req.uri,
		"ua", r.UserAgent(),
	}
}

func plain(w http.ResponseWriter, status int, body string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	noStore(h)
	w.WriteHeader(status)
	w.Write([]byte(body))
}
