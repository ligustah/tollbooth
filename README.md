# tollbooth

A small gate in front of a website. It makes anonymous visitors solve a
sub-second proof-of-work challenge in their browser and lets everyone else
through untouched. A solved challenge earns a signed cookie, bound to the
client's IP, that is valid for 7 days.

It stops crawler fleets that rotate IPs and never keep cookies: every new IP has
to run JavaScript and make a second request before it reaches the app.

## Modes

The same binary serves both modes at the same time:

- **Forward-auth.** The front proxy asks `GET /.tollbooth/auth` before each
  request. `200` means let it through. Any other answer, such as the `403`
  challenge page, goes to the client as is. Tollbooth reads `X-Forwarded-Method`,
  `X-Forwarded-Uri`, the client IP header and the original `Cookie`.
- **Reverse proxy.** Set `TOLLBOOTH_UPSTREAM`, and allowed requests are proxied
  there. The proxy streams request and response bodies, supports WebSockets and
  SSE, and passes the response through unmodified (no recompression). It
  preserves `Host`, and sets `X-Forwarded-For` and `X-Real-IP` to the client IP.

In both modes, the front proxy must route `/.tollbooth/*` to tollbooth without
gating it. The challenge page loads its script from there and posts its answer
there.

## Decision order

1. `TOLLBOOTH_BYPASS_PATH` matches the request URI (path and query): allow.
2. The client IP matches a blocked CIDR, country or ASN: block (`403`).
3. The user agent claims a listed bot, and the IP is verified if the rule has
   domains: allow.
4. The headers contradict the browser the user agent claims (HTTPS only): block.
5. A `TOLLBOOTH_BYPASS_COOKIES` cookie is present and matches: allow.
6. A valid pass cookie for this IP: allow.
7. Otherwise, a challenge. `GET` and `HEAD` get the challenge page; after
   solving, the page reloads the same URL. Other methods get a page explaining
   that the submission was held back. It renews the pass, then offers
   **Send again** (the browser re-posts the original form) or **Go back**.
   `OPTIONS` gets a plain `403`.

The challenge is stateless: it is an HMAC over the time, difficulty, a random
seed and the client IP, and it is valid for 5 minutes. The only state is a
bounded set of used seeds, which rejects replays.

## Difficulty

Difficulty is the number of leading zero bits the browser must find, so each
step doubles the work. It adapts on its own:

- **Per browser class.** Requests are bucketed by user agent into classes such
  as `chrome-windows`, `chrome-android` and `safari-ios`. Every minute,
  tollbooth compares a class's solves by first-time visitors with
  `max(TOLLBOOTH_ADAPTIVE_MIN_RATE, TOLLBOOTH_ADAPTIVE_FACTOR × baseline)`. The
  baseline is the class's usual solve rate, a moving average with a 6-hour half
  life.
  - Above that threshold, the class's difficulty goes up one step, to at most
    `TOLLBOOTH_MAX_DIFFICULTY`.
  - After 5 minutes below half of it, the difficulty comes down one step.
  - The baseline only learns while the class is not escalated, and slowly, so
    an attack can't teach it to accept the attack.
  - A crawler that imitates one browser makes only that browser's new visitors
    pay more.
- **Returning visitors.** A pass that stopped working because the IP changed or
  it expired still proves an earlier solve. Its holder gets the base difficulty,
  even while their class is escalated. This works up to
  `TOLLBOOTH_RETURNING_LIMIT` times a day per original pass, so one pass can't
  be replayed from many IPs.
  - The pass keeps the same ID across these re-solves.
  - The cookie is kept for `TOLLBOOTH_RETURNING_GRACE` beyond the pass's own
    expiry.

Clients that never run JavaScript never solve, so they don't move the
difficulty.

Set `TOLLBOOTH_ADAPTIVE_MIN_RATE` above a class's normal peak of first-time
visitors per minute. The default suits small sites. On a busy site, a low value
keeps the busiest class escalated.

To replay a Caddy JSON access log through the adaptive controller, run:

```sh
TOLLBOOTH_BACKTEST_LOG=caddy.log TOLLBOOTH_BYPASS_PATH='^/robots\.txt' go test ./internal/gate -run Backtest -v
```

## Configuration

| Variable | Default | |
|---|---|---|
| `TOLLBOOTH_LISTEN` | `:8923` | |
| `TOLLBOOTH_UPSTREAM` | – | Enables reverse-proxy mode, e.g. `http://app:8080`. |
| `TOLLBOOTH_PRESERVE_HOST` | `true` | |
| `TOLLBOOTH_CLIENT_IP_HEADER` | – | Header set by the trusted front proxy, e.g. `X-Real-IP`; for `X-Forwarded-For` the rightmost entry is used. Also enables trust in `X-Forwarded-Proto`/`-Host`. Empty: the TCP peer. |
| `TOLLBOOTH_IPV6_PREFIX` | `64` | IPv6 passes are bound to this prefix length. |
| `TOLLBOOTH_SECRET` / `TOLLBOOTH_SECRET_FILE` | random | At least 32 characters. Without one, passes do not survive a restart. |
| `TOLLBOOTH_DIFFICULTY` | `16` | Base difficulty in leading zero bits, 1–30. Each step doubles the work. |
| `TOLLBOOTH_MAX_DIFFICULTY` | base + 4 | Ceiling for adaptive escalation; set it equal to the base to turn escalation off. |
| `TOLLBOOTH_ADAPTIVE_MIN_RATE` | `30` | First-time solves per minute in one class below which the class never escalates. |
| `TOLLBOOTH_ADAPTIVE_FACTOR` | `4` | Escalate when a class solves this many times its baseline. |
| `TOLLBOOTH_RETURNING_LIMIT` | `3` | Base-difficulty re-solves per day for a returning visitor's pass; `0` turns this off. |
| `TOLLBOOTH_RETURNING_GRACE` | `720h` | How long after expiry a pass still counts as a returning visitor's. |
| `TOLLBOOTH_CHALLENGE_TTL` | `5m` | |
| `TOLLBOOTH_PASS_TTL` | `168h` | |
| `TOLLBOOTH_REPLAY_CAP` | `200000` | Maximum number of used seeds remembered per 6-minute window. |
| `TOLLBOOTH_COOKIE_NAME` | `tollbooth` | |
| `TOLLBOOTH_COOKIE_SECURE` | `true` | |
| `TOLLBOOTH_BYPASS_PATH` | – | A regular expression matched against path and query. |
| `TOLLBOOTH_BYPASS_COOKIES` | – | Space-separated `name` or `name=regex`, e.g. `mybbuser=^[0-9]+_[A-Za-z0-9]{50}$`. |
| `TOLLBOOTH_BOTS` | see below | Comma-separated `UA-substring[=domain\|domain]`. |
| `TOLLBOOTH_VERIFY_BOTS` | `true` | Check reverse and forward DNS for rules that list domains. |
| `TOLLBOOTH_BROWSER_CHECKS` | `true` | |
| `TOLLBOOTH_GEOIP_DB` | – | Space-separated `.mmdb` paths in GeoLite2, DB-IP Lite or IPinfo Lite format. |
| `TOLLBOOTH_BLOCK_COUNTRIES` | – | e.g. `CN, RU` |
| `TOLLBOOTH_BLOCK_ASNS` | – | e.g. `AS45102, 132203` |
| `TOLLBOOTH_BLOCK_CIDRS` | – | e.g. `198.51.100.0/24, 2001:db8::/32` |
| `TOLLBOOTH_SITE_NAME` | – | Shown on the default page. |
| `TOLLBOOTH_TEMPLATE` | – | A custom page as a Go `html/template`; see below. |
| `TOLLBOOTH_ASSETS_DIR` | – | Served at `/.tollbooth/assets/` (logo, CSS). |
| `TOLLBOOTH_METRICS_LISTEN` | – | e.g. `:9090`. Prometheus metrics at `/`. |
| `TOLLBOOTH_LOG_LEVEL` | `info` | `debug` also logs every allowed request. |

Default bots: Googlebot, Google-InspectionTool, bingbot, Applebot and YandexBot,
each verified by DNS. DuckDuckBot, Discordbot, TelegramBot, Twitterbot,
Slackbot, facebookexternalhit, WhatsApp and LinkedInBot are matched by user
agent only.

Browser checks block only header combinations that no real browser sends over
HTTPS:
- Chrome 90+, Firefox 90+ or Safari 17+ without `Sec-Fetch-Mode`.
- Chromium without `Sec-CH-UA`, or with a `Sec-CH-UA` whose version, mobile flag
  or platform (Windows/macOS) contradicts the user agent.

### Custom page

The template receives `.Lang`, `.SiteName`, `.Mode` (`challenge` or
`resubmit`), `.Heading`, `.Message`, `.T` (all strings) and `.AssetsURL`. It
must render `{{template "widget" .}}` exactly once. The widget is the progress
bar (`.tb-track`, `.tb-bar`), the status line (`.tb-status`), the buttons
(`.tb-button`), a noscript note and the script tag. Start from
[internal/gate/web/page.html](internal/gate/web/page.html).

## Endpoints

- `/.tollbooth/auth`: forward-auth.
- `/.tollbooth/verify`, `/.tollbooth/check`, `/.tollbooth/static/*`: used by the
  challenge page.
- `/.tollbooth/assets/*`: files from `TOLLBOOTH_ASSETS_DIR`.
- `/.tollbooth/healthz`: health check. The image's `HEALTHCHECK` runs
  `/tollbooth healthcheck`.

## Logs and metrics

The logs are JSON on stdout, one line per decision (`challenge`, `block`,
`allow` for bots, `verify-ok` with `solve_ms`, `verify-fail` with a reason),
with the IP, method, host, URI and user agent.

The metrics are `tollbooth_requests_total{decision,reason}`,
`tollbooth_difficulty{class}` and `tollbooth_replay_entries`. Successful
verifications are counted under the reasons `new` and `returning`. When a
class's difficulty changes, a `difficulty` line is logged.

## Caddy (forward-auth)

```caddyfile
handle /.tollbooth/* {
	reverse_proxy tollbooth:8923 {
		header_up X-Real-IP {remote_host}
	}
}
handle {
	forward_auth tollbooth:8923 {
		uri /.tollbooth/auth
		header_up X-Real-IP {remote_host}
	}
	reverse_proxy app:8080
}
```

Run tollbooth with `TOLLBOOTH_CLIENT_IP_HEADER=X-Real-IP`. The client IP must
be the same in both blocks, or passes will not match.
