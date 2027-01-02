package agents

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/redis/go-redis/v9"
)

const maxLog = 32 << 20

// SaveError says which half of a Save call failed, so the tracker only retries that half.
type SaveError struct {
	Err            error
	Agents, Events bool // the agents or events half is missing and must be retried
}

func (e *SaveError) Error() string { return e.Err.Error() }
func (e *SaveError) Unwrap() error { return e.Err }

func retentionOr(d time.Duration) time.Duration {
	if d <= 0 {
		return Retention
	}
	return d
}

type Memory struct{}

func (Memory) Load() ([]Agent, []Event, error) { return nil, nil, nil }
func (Memory) Save([]Agent, []Event) error     { return nil }
func (Memory) Close() error                    { return nil }

// File appends JSON lines. The last line for an agent wins on load.
// Retention defaults to Retention when zero.
type File struct {
	Dir       string
	Retention time.Duration
}

func (f File) retention() time.Duration { return retentionOr(f.Retention) }
func (f File) agentsPath() string       { return filepath.Join(f.Dir, "agents.jsonl") }
func (f File) eventsPath() string       { return filepath.Join(f.Dir, "events.jsonl") }

func freshAgents(lines []Agent, keep time.Duration, now time.Time) []Agent {
	latest := map[string]Agent{}
	for _, a := range lines {
		latest[a.ID] = a
	}
	var out []Agent
	for _, a := range latest {
		if now.Sub(a.LastSeen) < keep {
			out = append(out, a)
		}
	}
	return out
}

func freshEvents(events []Event, keep time.Duration, now time.Time) []Event {
	var out []Event
	for _, e := range events {
		if now.Sub(e.Time) < keep {
			out = append(out, e)
		}
	}
	return out
}

func (f File) Load() ([]Agent, []Event, error) {
	lines, err := readLines[Agent](f.agentsPath())
	if err != nil {
		return nil, nil, err
	}
	now, keep := time.Now(), f.retention()
	out := freshAgents(lines, keep, now)
	events, err := readLines[Event](f.eventsPath())
	if err != nil {
		return out, nil, err
	}
	return out, freshEvents(events, keep, now), nil
}

func (f File) Save(agents []Agent, events []Event) error {
	if err := appendLines(f.agentsPath(), agents); err != nil {
		// Nothing was written yet, so the next flush retries both halves.
		return &SaveError{Err: err, Agents: true, Events: true}
	}
	if err := appendLines(f.eventsPath(), events); err != nil {
		// The agents are already on disk; replaying them would only grow the log.
		return &SaveError{Err: err, Events: true}
	}
	if size(f.eventsPath()) > maxLog {
		if err := f.rotateEvents(); err != nil {
			slog.Warn("store: rotating events failed", "err", err)
		}
	}
	if size(f.agentsPath()) > maxLog {
		if err := f.compact(); err != nil {
			slog.Warn("store: compacting agents failed", "err", err)
		}
	}
	return nil
}

func (f File) rotateEvents() error {
	if err := f.Prune(time.Now()); err != nil {
		return err
	}
	if size(f.eventsPath()) <= maxLog {
		return nil
	}
	return os.Rename(f.eventsPath(), f.eventsPath()+".1")
}

// Prune rewrites the events file without events older than Retention.
func (f File) Prune(now time.Time) error {
	path := f.eventsPath()
	in, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		in.Close()
		return err
	}
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		in.Close()
		return err
	}
	w := bufio.NewWriter(out)
	sc := bufio.NewScanner(in)
	sc.Buffer(nil, 1<<20)
	cutoff := now.Add(-f.retention())
	total, kept := 0, 0
	for sc.Scan() {
		total++
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) != nil || !e.Time.After(cutoff) {
			continue
		}
		kept++
		if _, err := w.Write(append(sc.Bytes(), '\n')); err != nil {
			out.Close()
			in.Close()
			os.Remove(tmp)
			return err
		}
	}
	// Close both handles before replace: Windows refuses to rename over an open file.
	err = errors.Join(sc.Err(), w.Flush(), out.Close(), in.Close())
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if kept == total {
		return os.Remove(tmp)
	}
	return os.Rename(tmp, path)
}

func (f File) compact() error {
	lines, err := readLines[Agent](f.agentsPath())
	if err != nil {
		return err
	}
	agents := freshAgents(lines, f.retention(), time.Now())
	tmp := f.agentsPath() + ".tmp"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := appendLines(tmp, agents); err != nil {
		return err
	}
	if len(agents) == 0 {
		if err := os.WriteFile(tmp, nil, 0o600); err != nil {
			return err
		}
	}
	return os.Rename(tmp, f.agentsPath())
}

func (f File) Close() error { return nil }

func size(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

func readLines[T any](path string) ([]T, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []T
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var v T
		// A crash can cut the last line short; the rest of the log is still good.
		if json.Unmarshal(sc.Bytes(), &v) == nil {
			out = append(out, v)
		}
	}
	return out, sc.Err()
}

func appendLines[T any](path string, items []T) error {
	if len(items) == 0 {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	start := int64(0)
	if info, err := f.Stat(); err == nil {
		start = info.Size()
	}
	fail := func(err error) error {
		// Leave no half-written batch behind, so a retry does not duplicate lines.
		f.Truncate(start)
		f.Close()
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	for _, v := range items {
		if err := enc.Encode(v); err != nil {
			return fail(err)
		}
	}
	if err := w.Flush(); err != nil {
		return fail(err)
	}
	return f.Close()
}

const (
	redisAgent  = "slow_cooker:agent:"
	redisEvents = "slow_cooker:events"
	redisSync   = "slow_cooker:sync"
	redisWait   = 10 * time.Second
)

type Redis struct {
	client    *redis.Client
	retention time.Duration
}

func NewRedis(url string) (Redis, error) {
	return NewRedisWithRetention(url, Retention)
}

// NewRedisWithRetention keeps agents and events for d; zero uses Retention.
func NewRedisWithRetention(url string, d time.Duration) (Redis, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return Redis{}, fmt.Errorf("redis url: %w", err)
	}
	return Redis{redis.NewClient(opt), retentionOr(d)}, nil
}

func (r Redis) keep() time.Duration { return retentionOr(r.retention) }

func (r Redis) Load() ([]Agent, []Event, error) {
	ctx, cancel := context.WithTimeout(context.Background(), redisWait)
	defer cancel()
	now, keep := time.Now(), r.keep()
	var out []Agent
	var cursor uint64
	for {
		keys, next, err := r.client.Scan(ctx, cursor, redisAgent+"*", 1000).Result()
		if err != nil {
			return nil, nil, fmt.Errorf("redis: %w", err)
		}
		if len(keys) > 0 {
			values, err := r.client.MGet(ctx, keys...).Result()
			if err != nil {
				return nil, nil, fmt.Errorf("redis: %w", err)
			}
			for _, v := range values {
				var a Agent
				if s, ok := v.(string); ok && json.Unmarshal([]byte(s), &a) == nil && now.Sub(a.LastSeen) < keep {
					out = append(out, a)
				}
			}
		}
		if cursor = next; cursor == 0 {
			break
		}
	}
	raw, err := r.client.LRange(ctx, redisEvents, 0, -1).Result()
	if err != nil {
		return nil, nil, fmt.Errorf("redis: %w", err)
	}
	var events []Event
	for _, s := range raw {
		var e Event
		if json.Unmarshal([]byte(s), &e) == nil && now.Sub(e.Time) < keep {
			events = append(events, e)
		}
	}
	return out, events, nil
}

func (r Redis) Save(agents []Agent, events []Event) error {
	ctx, cancel := context.WithTimeout(context.Background(), redisWait)
	defer cancel()
	keep := r.keep()
	published := make([][]byte, 0, len(agents))
	_, err := r.client.TxPipelined(ctx, func(p redis.Pipeliner) error {
		for _, a := range agents {
			data, err := json.Marshal(a)
			if err != nil {
				return err
			}
			p.Set(ctx, redisAgent+a.ID, data, keep)
			published = append(published, data)
		}
		for _, e := range events {
			data, err := json.Marshal(e)
			if err != nil {
				return err
			}
			p.RPush(ctx, redisEvents, data)
		}
		p.LTrim(ctx, redisEvents, -maxEvents, -1)
		return nil
	})
	if err != nil {
		return err
	}
	// Tell the other instances about changed agents so their traps follow along.
	for _, data := range published {
		if err := r.client.Publish(ctx, redisSync, data).Err(); err != nil {
			slog.Warn("store: redis publish failed", "err", err)
			break
		}
	}
	return nil
}

// Watch calls notify for every agent another instance saves. The returned stop
// function ends the subscription.
func (r Redis) Watch(notify func(Agent)) (func(), error) {
	ctx, cancel := context.WithCancel(context.Background())
	pubsub := r.client.Subscribe(ctx, redisSync)
	if _, err := pubsub.Receive(ctx); err != nil {
		cancel()
		pubsub.Close()
		return nil, fmt.Errorf("redis subscribe: %w", err)
	}
	ch := pubsub.Channel()
	go func() {
		for msg := range ch {
			var a Agent
			if json.Unmarshal([]byte(msg.Payload), &a) == nil {
				notify(a)
			}
		}
	}()
	return func() {
		cancel()
		pubsub.Close()
	}, nil
}

// Prune drops expired events from the head of the list, where they pile up.
func (r Redis) Prune(now time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), redisWait)
	defer cancel()
	raw, err := r.client.LRange(ctx, redisEvents, 0, -1).Result()
	if err != nil {
		return fmt.Errorf("redis: %w", err)
	}
	cutoff := now.Add(-r.keep())
	drop := 0
	for _, s := range raw {
		var e Event
		if json.Unmarshal([]byte(s), &e) == nil && e.Time.After(cutoff) {
			break
		}
		drop++
	}
	if drop == 0 {
		return nil
	}
	if drop >= len(raw) {
		err = r.client.Del(ctx, redisEvents).Err()
	} else {
		err = r.client.LTrim(ctx, redisEvents, int64(drop), -1).Err()
	}
	if err != nil {
		return fmt.Errorf("redis: %w", err)
	}
	return nil
}

func (r Redis) Close() error { return r.client.Close() }
