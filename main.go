// Command tollbooth is a reverse proxy and forward-auth service that makes
// anonymous visitors solve a small proof-of-work challenge.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ligustah/tollbooth/internal/config"
	"github.com/ligustah/tollbooth/internal/gate"
	"github.com/ligustah/tollbooth/internal/proxy"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "tollbooth:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	if cfg.SecretRandom {
		log.Warn("no TOLLBOOTH_SECRET set; using a random one, so passes will not survive a restart")
	}

	var upstream http.Handler
	if cfg.Upstream != nil {
		upstream = proxy.New(proxy.Options{
			Upstream:       cfg.Upstream,
			PreserveHost:   cfg.PreserveHost,
			TrustForwarded: cfg.ClientIPHeader != "",
			ClientIP:       func(r *http.Request) string { return gate.ClientIP(r, cfg.ClientIPHeader).String() },
			Log:            log,
		})
	}
	g, err := gate.New(cfg, log, upstream)
	if err != nil {
		return err
	}
	defer g.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	servers := []*http.Server{{
		Addr:              cfg.Listen,
		Handler:           g,
		Protocols:         &protocols,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}}
	if cfg.MetricsListen != "" {
		servers = append(servers, &http.Server{
			Addr:              cfg.MetricsListen,
			Handler:           g.Metrics(),
			ReadHeaderTimeout: 5 * time.Second,
		})
	}

	errc := make(chan error, len(servers))
	for _, s := range servers {
		ln, err := net.Listen("tcp", s.Addr)
		if err != nil {
			return err
		}
		go func() { errc <- s.Serve(ln) }()
	}
	mode := "forward-auth"
	if cfg.Upstream != nil {
		mode = "proxy+forward-auth"
	}
	log.Info("listening", "addr", cfg.Listen, "mode", mode, "metrics", cfg.MetricsListen, "difficulty", cfg.Difficulty)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, s := range servers {
		if err := s.Shutdown(shutdownCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
	}
	return nil
}

// healthcheck probes the local health endpoint, for container healthchecks
// in images without a shell.
func healthcheck() int {
	addr := os.Getenv("TOLLBOOTH_LISTEN")
	if addr == "" {
		addr = ":8923"
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + gate.Prefix + "healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "status", resp.Status)
		return 1
	}
	return 0
}
