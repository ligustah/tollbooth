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
  request. `200` means let it through. Any other answer, such as the `402`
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

Tollbooth never blocks: anyone who pays may enter. The price depends on load
and risk (see [Difficulty](#difficulty)).

1. `TOLLBOOTH_BYPASS_PATH` matches the request URI (path and query): allow.
2. The user agent claims a listed bot, and the IP is verified if the rule has
   domains, or the bot is within its allowance if it has none: allow.
3. A `TOLLBOOTH_BYPASS_COOKIES` cookie is present and matches: allow.
4. A valid pass cookie for this IP: allow. A pass past half its lifetime is
   renewed on the way, so active visitors never solve again.
5. Otherwise, a challenge. `GET` and `HEAD` get the challenge page; after
   solving, the page reloads the same URL. Other methods get a page explaining
   that the submission was held back. It renews the pass, then offers
   **Send again** (the browser re-posts the original form) or **Go back**.
   `OPTIONS` gets a plain `403`.

The challenge is stateless: it is an HMAC over the time, difficulty, a random
seed and the client IP, and it is valid for 30 minutes. The only state is a
bounded set of used seeds, which rejects replays.

## Difficulty

Difficulty is the number of leading zero bits the browser must find, so each
step doubles the work. It adapts on its own:

- **Per fingerprint and per browser class.** Every challenge is counted in two
  buckets:
  - a browser class from the user agent, such as `chrome-windows`,
    `chrome-android` or `safari-ios`;
  - a fingerprint within it: the class, the client's HTTP version, its
    `Accept-Encoding` set, its first language and the set of header names it
    sent. Up to 4096 fingerprints are tracked.

  Every minute, tollbooth compares each bucket's solves by first-time visitors
  with `max(TOLLBOOTH_ADAPTIVE_MIN_RATE, TOLLBOOTH_ADAPTIVE_FACTOR × baseline)`.
  The baseline is the bucket's usual solve rate, a moving average with a 6-hour
  half life.
  - Above the threshold, the bucket goes up by log2(solves ÷ threshold) steps,
    at least one. So a large flood reaches `TOLLBOOTH_MAX_DIFFICULTY` within a
    few minutes.
  - After 5 minutes below half of the threshold, it comes down one step.
  - The baseline only learns while the bucket is not escalated, and slowly, so
    an attack can't teach it to accept the attack.
  - A client pays the higher of its fingerprint's and its class's difficulty.
  - Solves in an escalated fingerprint do not count for the class. A crawler
    with a stable fingerprint therefore pays alone. One that varies its headers
    spreads over many fingerprints, and then its whole class pays.
- **Risk.** Some traits are rare in real browsers. A client that shows any of
  them is counted in buckets of its own (its class gets a `-risky` suffix),
  so its load raises only its own price. These are the signals:
  - over HTTPS, a client claiming to be Chrome, Firefox or Safari:
    - doesn't accept Brotli (`br`) compression;
    - uses HTTP/1.1 (needs the client's HTTP version; see
      `TOLLBOOTH_CLIENT_PROTO_HEADER`);
    - sends headers that contradict its user agent (with
      `TOLLBOOTH_BROWSER_CHECKS`): no `Sec-Fetch-Mode` from Chrome 90+,
      Firefox 90+ or Safari 17+, or Chromium client hints that are missing or
      whose version, mobile flag or platform contradicts the user agent;
  - a Chrome user agent:
    - claims a version more than about nine months old, estimated from the
      clock;
    - sends `Sec-CH-UA` without `Sec-CH-UA-Mobile` or `Sec-CH-UA-Platform`;
  - the IP is in `TOLLBOOTH_RISKY_CIDRS`, `_COUNTRIES` or `_ASNS`;
  - the user agent claims a listed bot that failed DNS verification.

  `TOLLBOOTH_RISK_BITS` also adds that much difficulty per signal; by default
  it adds none. The `challenge` log line lists the signals under `risk`.
- **Under attack.** While a client's adaptive difficulty is above the base, the page
  says the site is under heavy automated traffic. After a second, it shows the
  expected time on that device.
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

Expected solve times. Browsers run up to 8 workers in JavaScript, at about
3.5 M hashes/s per desktop core; native code is roughly 10× faster per core.
Each solve's time varies a lot around the expected value. The desktop column
is measured; the phone columns are estimates.

| Difficulty | Hashes | Desktop | Fast phone | Slow phone | One server core (JS) |
|---|---|---|---|---|---|
| 16 | 65 k | instant | instant | < 0.1 s | 0.02 s |
| 20 | 1 M | < 0.1 s | 0.2 s | 0.5 s | 0.3 s |
| 22 | 4 M | 0.2 s | 0.7 s | 2 s | 1.2 s |
| 24 | 17 M | 0.6 s | 3 s | 8 s | 5 s |
| 26 | 67 M | 2.4 s | 11 s | 35 s | 19 s |
| 28 | 268 M | 10 s | 45 s | 2 min | 77 s |

To replay a Caddy JSON access log through the gate's pricing and see the
expected waits, run:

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
| `TOLLBOOTH_CLIENT_PROTO_HEADER` | – | Header in which the front proxy passes the client's HTTP version (Caddy: `{http.request.proto}`). Feeds the fingerprint; without it, behind a proxy the version is unknown. |
| `TOLLBOOTH_IPV6_PREFIX` | `64` | IPv6 passes are bound to this prefix length. |
| `TOLLBOOTH_SECRET` / `TOLLBOOTH_SECRET_FILE` | random | At least 32 characters. Without one, passes do not survive a restart. |
| `TOLLBOOTH_DIFFICULTY` | `16` | Base difficulty in leading zero bits, 1–30. Each step doubles the work. |
| `TOLLBOOTH_MAX_DIFFICULTY` | base + 12, at most 30 | Ceiling for adaptive escalation; set it equal to the base to turn escalation off. |
| `TOLLBOOTH_ADAPTIVE_MIN_RATE` | `30` | First-time solves per minute in one bucket below which it never escalates. |
| `TOLLBOOTH_ADAPTIVE_FACTOR` | `4` | Escalate when a bucket solves this many times its baseline. |
| `TOLLBOOTH_RISK_BITS` | `0` | Extra difficulty per risk signal, up to `TOLLBOOTH_MAX_DIFFICULTY`. |
| `TOLLBOOTH_RETURNING_LIMIT` | `3` | Base-difficulty re-solves per day for a returning visitor's pass; `0` turns this off. |
| `TOLLBOOTH_RETURNING_GRACE` | `720h` | How long after expiry a pass still counts as a returning visitor's. |
| `TOLLBOOTH_CHALLENGE_TTL` | `30m` | Long enough for a slow phone at the ceiling. |
| `TOLLBOOTH_PASS_TTL` | `168h` | Renewed once less than half is left. |
| `TOLLBOOTH_AUTH_RENEW` | `redirect` | How `/.tollbooth/auth` hands out a renewed pass: `redirect` or `cookie` (see [Caddy](#caddy-forward-auth)). |
| `TOLLBOOTH_REPLAY_CAP` | `200000` | Maximum number of used seeds remembered per challenge TTL + 1 minute. |
| `TOLLBOOTH_COOKIE_NAME` | `tollbooth` | |
| `TOLLBOOTH_COOKIE_SECURE` | `true` | |
| `TOLLBOOTH_BYPASS_PATH` | – | A regular expression matched against path and query. |
| `TOLLBOOTH_BYPASS_COOKIES` | – | Space-separated `name` or `name=regex`, e.g. `mybbuser=^[0-9]+_[A-Za-z0-9]{50}$`. |
| `TOLLBOOTH_BOTS` | see below | Comma-separated `UA-substring[=domain\|domain]`. |
| `TOLLBOOTH_VERIFY_BOTS` | `true` | Check reverse and forward DNS for rules that list domains. |
| `TOLLBOOTH_BOT_ALLOWANCE` | `30` | Requests per minute each bot without DNS verification gets for free. `0` challenges them always. |
| `TOLLBOOTH_BROWSER_CHECKS` | `true` | Header contradictions count as a risk signal. |
| `TOLLBOOTH_GEOIP_DB` | – | Space-separated `.mmdb` paths in GeoLite2, DB-IP Lite or IPinfo Lite format. |
| `TOLLBOOTH_RISKY_COUNTRIES` | – | Risk signal, e.g. `CN, RU`. Needs `TOLLBOOTH_GEOIP_DB`. |
| `TOLLBOOTH_RISKY_ASNS` | – | Risk signal, e.g. `AS45102, 132203`. Needs `TOLLBOOTH_GEOIP_DB`. |
| `TOLLBOOTH_RISKY_CIDRS` | – | Risk signal, e.g. `198.51.100.0/24, 2001:db8::/32` |
| `TOLLBOOTH_RISKY_CIDRS_FILE` | – | More risky CIDRs from a file: one or more per line, `#` starts a comment. |
| `TOLLBOOTH_SITE_NAME` | – | Shown on the default page. |
| `TOLLBOOTH_TEMPLATE` | – | A custom page as a Go `html/template`; see below. |
| `TOLLBOOTH_ASSETS_DIR` | – | Served at `/.tollbooth/assets/` (logo, CSS). |
| `TOLLBOOTH_METRICS_LISTEN` | – | e.g. `:9090`. Prometheus metrics at `/`. |
| `TOLLBOOTH_LOG_LEVEL` | `info` | `debug` also logs every allowed request. |

Default bots: Googlebot, Google-InspectionTool, bingbot, Applebot and YandexBot,
each verified by DNS. DuckDuckBot and these link-preview bots are matched by
user agent only: Discord, Telegram, X, Slack, Facebook/Instagram/iMessage,
WhatsApp, LinkedIn, Teams/Skype, Mastodon, Bluesky, Reddit, Pinterest, VK,
Matrix (Synapse), Zulip, Iframely and Embedly.

Anyone can send those user agents, so each of them passes only while its
allowance lasts (`TOLLBOOTH_BOT_ALLOWANCE` per minute). A flood of fake
Discordbots then gets the challenge, and only Discord's link previews suffer
until it stops. Every listed bot adds its own allowance.

### Custom page

The template receives `.Lang`, `.SiteName`, `.Mode` (`challenge` or
`resubmit`), `.UnderAttack`, `.Heading`, `.Message`, `.T` (all strings) and
`.AssetsURL`. It
must render `{{template "widget" .}}` exactly once. The widget is the progress
bar (`.tb-track`, `.tb-bar`), the under-attack notice (`.tb-notice`) and
estimate (`.tb-estimate`), the status line (`.tb-status`), the buttons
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

The logs are JSON on stdout, one line per decision (`challenge` with
`difficulty` and `risk`, `allow` for bots, `verify-ok` with `solve_ms`, `verify-fail` with a reason),
with the IP, method, host, URI and user agent.

The metrics are `tollbooth_requests_total{decision,reason}`,
`tollbooth_difficulty{class}`, `tollbooth_escalated_fingerprints` and
`tollbooth_replay_entries`. Successful
verifications are counted under the reasons `new` and `returning`. When a
class's or fingerprint's difficulty changes, a `difficulty` line is logged.

## Caddy (forward-auth)

```caddyfile
handle /.tollbooth/* {
	reverse_proxy tollbooth:8923 {
		header_up X-Real-IP {remote_host}
		header_up X-Client-Proto {http.request.proto}
	}
}
handle {
	forward_auth tollbooth:8923 {
		uri /.tollbooth/auth
		header_up X-Real-IP {remote_host}
		header_up X-Client-Proto {http.request.proto}
	}
	reverse_proxy app:8080
}
```

A renewed pass has to reach the browser, but `forward_auth` drops the
`Set-Cookie` of a `200` answer. With `TOLLBOOTH_AUTH_RENEW=redirect`, the
default, tollbooth answers that `GET` or `HEAD` with a `307` back to the same
URL instead, carrying the new cookie; the browser follows it once. Other
methods pass and renew on the next page view.

To skip the extra round trip, set `TOLLBOOTH_AUTH_RENEW=cookie` and spell
`forward_auth` out so the cookie on the `200` is passed on:

```caddyfile
handle {
	route {
		reverse_proxy tollbooth:8923 {
			method GET
			rewrite /.tollbooth/auth
			header_up X-Forwarded-Method {method}
			header_up X-Forwarded-Uri {uri}
			header_up X-Real-IP {remote_host}
			header_up X-Client-Proto {http.request.proto}
			@renew {
				status 2xx
				header Set-Cookie *
			}
			handle_response @renew {
				header +Set-Cookie {rp.header.Set-Cookie}
			}
			@allowed status 2xx
			handle_response @allowed {
				vars
			}
		}
		reverse_proxy app:8080
	}
}
```

Run tollbooth with `TOLLBOOTH_CLIENT_IP_HEADER=X-Real-IP` and
`TOLLBOOTH_CLIENT_PROTO_HEADER=X-Client-Proto`. The client IP must
be the same in both blocks, or passes will not match.
