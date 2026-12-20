// Package proxy is tollbooth's transparent reverse proxy to the upstream.
package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"
)

// Options configures New.
type Options struct {
	Upstream *url.URL
	// PreserveHost forwards the client's Host header instead of the upstream's.
	PreserveHost bool
	// TrustForwarded passes the client's X-Forwarded-Proto and
	// X-Forwarded-Host through; set it only behind a trusted proxy.
	TrustForwarded bool
	// ClientIP returns the client address to send as X-Forwarded-For and
	// X-Real-IP.
	ClientIP func(*http.Request) string
	Log      *slog.Logger
}

// New returns a reverse proxy that streams request and response bodies
// unbuffered and unmodified, including upgrades such as WebSockets.
func New(o Options) *httputil.ReverseProxy {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableCompression = true
	transport.MaxIdleConns = 512
	transport.MaxIdleConnsPerHost = 256
	transport.IdleConnTimeout = 90 * time.Second
	transport.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext

	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(o.Upstream)
			if o.PreserveHost {
				pr.Out.Host = pr.In.Host
			}
			ip := o.ClientIP(pr.In)
			h := pr.Out.Header
			h.Set("X-Forwarded-For", ip)
			h.Set("X-Real-IP", ip)

			proto := "http"
			if pr.In.TLS != nil {
				proto = "https"
			}
			host := pr.In.Host
			if o.TrustForwarded {
				if v := pr.In.Header.Get("X-Forwarded-Proto"); v != "" {
					proto = v
				}
				if v := pr.In.Header.Get("X-Forwarded-Host"); v != "" {
					host = v
				}
			}
			h.Set("X-Forwarded-Proto", proto)
			h.Set("X-Forwarded-Host", host)
		},
		Transport:     transport,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			o.Log.Warn("upstream error", "err", err, "method", r.Method, "uri", r.URL.RequestURI())
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			w.Write([]byte("Bad Gateway"))
		},
	}
}
