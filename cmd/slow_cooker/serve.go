package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/term"

	"github.com/msoedov/slow_cooker/internal/agents"
	"github.com/msoedov/slow_cooker/internal/alert"
	"github.com/msoedov/slow_cooker/internal/bait"
	"github.com/msoedov/slow_cooker/internal/config"
	"github.com/msoedov/slow_cooker/internal/logcolor"
	"github.com/msoedov/slow_cooker/internal/lure"
	"github.com/msoedov/slow_cooker/internal/rules"
	"github.com/msoedov/slow_cooker/internal/sshd"
	"github.com/msoedov/slow_cooker/internal/tarpit"
	"github.com/msoedov/slow_cooker/internal/web"
	"github.com/msoedov/slow_cooker/plugins"
)

func serve(ctx context.Context, c config.Config) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if os.Getenv("NO_COLOR") == "" && term.IsTerminal(int(os.Stderr.Fd())) {
		log.SetOutput(logcolor.Writer{Out: os.Stderr})
	}
	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		return err
	}
	secret, err := loadSecret(filepath.Join(c.DataDir, "secret"))
	if err != nil {
		return err
	}
	set, err := rules.Compile(c.Rules, c.Traps, c.Allow)
	if err != nil {
		return err
	}
	trusted, err := rules.ParseNets(c.TrustedProxies)
	if err != nil {
		return err
	}
	catalog, err := lure.Load(c.Inject.Catalog)
	if err != nil {
		return err
	}
	store, err := openStore(c)
	if err != nil {
		return err
	}
	world := func(id string) bait.World { return bait.NewWorld(secret, id, c.SSH.Advertise) }
	tracker, err := agents.New(secret, store, func(id string) []string { return world(id).Secrets() })
	if err != nil {
		return errors.Join(err, store.Close())
	}
	defer func() {
		if err := tracker.Close(); err != nil {
			slog.Error("store close failed", "err", err)
		}
	}()

	pit := &tarpit.Pit{PageTime: c.Tarpit.PageTime, Rate: c.Tarpit.BytesPerSecond, MaxHold: c.Tarpit.MaxHold, Limit: c.Tarpit.MaxConnections}
	alerts := alert.Start(ctx, c.Alerts, time.Second)
	listeners := []func(agents.Event){alerts.Notify, logEvent}
	routes := map[string]http.Handler{}
	for name, options := range c.Plugins {
		p, err := plugins.Start(name, plugins.Host{Options: options, Stats: tracker.Stats, Held: pit.Held})
		if err != nil {
			return err
		}
		if p.OnEvent != nil {
			listeners = append(listeners, p.OnEvent)
		}
		if p.Handler != nil {
			routes[p.Route] = p.Handler
		}
	}
	tracker.OnEvent = func(e agents.Event) {
		for _, f := range listeners {
			f(e)
		}
	}

	guard := web.Guard{Rules: set, Tracker: tracker, Trusted: trusted, Sticky: c.Sticky, Observe: c.Mode == "observe"}
	trap := &http.Server{
		Handler: &web.Trap{
			Guard: guard, Pit: pit, ErrorRate: c.Tarpit.ErrorRate, World: world,
			Lure: web.Lure{Catalog: catalog, Secret: secret, Headers: c.Inject.Headers, Body: c.Inject.Body, Rate: c.Inject.Rate},
		},
		ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10,
	}
	control := &http.Server{
		Handler:     web.Control(&guard, pit, c.Token, routes),
		ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 64 << 10,
	}
	stats := tracker.Stats()
	slog.Info("starting", "mode", c.Mode, "rules", len(set.Rules()), "traps", c.Traps, "store", c.Store.Type, "known_agents", stats.Agents,
		"alerts", len(c.Alerts), "inject_headers", c.Inject.Headers, "inject_body", c.Inject.Body)
	failed := make(chan error, 3)
	for _, s := range []struct {
		name, addr string
		server     *http.Server
	}{{"trap", c.Listen, trap}, {"control", c.Control, control}} {
		l, err := net.Listen("tcp", s.addr)
		if err != nil {
			return err
		}
		defer s.server.Close()
		slog.Info("listening", "what", s.name, "addr", l.Addr().String())
		go func() { failed <- s.server.Serve(l) }()
	}
	if c.SSH.Listen != "" && c.Mode != "observe" {
		key, err := sshd.LoadKey(filepath.Join(c.DataDir, "ssh_host_key"))
		if err != nil {
			return err
		}
		l, err := net.Listen("tcp", c.SSH.Listen)
		if err != nil {
			return err
		}
		slog.Info("listening", "what", "ssh", "addr", l.Addr().String())
		s := &sshd.Server{
			Tracker: tracker, Rules: set, World: world, Key: key, Sticky: c.Sticky, MaxHold: c.Tarpit.MaxHold,
			Delay: c.SSH.Delay, AcceptAfter: c.SSH.AcceptAfter, MaxSessions: c.SSH.MaxSessions,
		}
		go func() {
			if err := s.Serve(ctx, l); err != nil {
				failed <- err
			}
		}()
	}
	select {
	case <-ctx.Done():
		stats := tracker.Stats()
		slog.Info("stopping", "agents", stats.Agents, "hits", stats.Hits, "wasted", (time.Duration(stats.WastedMS) * time.Millisecond).String(), "held", pit.Held())
		return nil
	case err := <-failed:
		return err
	}
}

func logEvent(e agents.Event) {
	if e.Kind == agents.RequestDone {
		return // the trap already logs its own "request done" line with the same fields
	}
	slog.Info(e.Kind, "agent", e.Agent, "ip", e.IP, "client", e.Client, "rule", e.Rule, "detail", e.Detail)
}

func openStore(c config.Config) (agents.Store, error) {
	switch c.Store.Type {
	case "redis":
		return agents.NewRedis(c.Store.URL)
	case "memory":
		return agents.Memory{}, nil
	}
	return agents.File{Dir: c.DataDir}, nil
}

// loadSecret keeps agent ids and fake passwords the same across restarts.
func loadSecret(file string) ([]byte, error) {
	secret, err := os.ReadFile(file)
	if err == nil && len(secret) < 32 {
		return nil, fmt.Errorf("%s is damaged: expected 32 bytes, found %d", file, len(secret))
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return secret, err
	}
	secret = make([]byte, 32)
	rand.Read(secret)
	return secret, os.WriteFile(file, secret, 0o600)
}
