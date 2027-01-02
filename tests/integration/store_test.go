package integration

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/msoedov/slow_cooker/internal/agents"
)

func TestStoresSurviveRestart(t *testing.T) {
	t.Parallel()
	mini := miniredis.RunT(t)
	dir := t.TempDir()
	stores := map[string]func() (agents.Store, error){
		"file":  func() (agents.Store, error) { return agents.File{Dir: dir}, nil },
		"redis": func() (agents.Store, error) { return agents.NewRedis("redis://" + mini.Addr()) },
	}
	for name, open := range stores {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store, err := open()
			if err != nil {
				t.Fatal(err)
			}
			tr := tracker(t, store)
			id := tr.Trap("6.6.6.6", "bot", time.Hour, "env", "GET /.env").ID
			tr.Hit(id)
			tr.Waste(id, 3*time.Second)
			if err := tr.Close(); err != nil {
				t.Fatal(err)
			}
			if store, err = open(); err != nil {
				t.Fatal(err)
			}
			tr = tracker(t, store)
			defer tr.Close()
			if got := tr.Stats(); !tr.Trapped("6.6.6.6", "bot") || got.Agents != 1 || got.Hits != 1 || got.WastedMS != 3000 || len(tr.Events(id)) != 1 {
				t.Errorf("after restart: %+v, %d events", got, len(tr.Events(id)))
			}
			if !tr.IsCanary(world(id).DBPassword) {
				t.Error("leaked secrets are forgotten")
			}
		})
	}
}

func TestStoreErrors(t *testing.T) {
	t.Parallel()
	if _, err := agents.NewRedis("nope"); err == nil {
		t.Error("bad url: want an error")
	}
	down, err := agents.NewRedis("redis://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agents.New(secret, down, canaries); err == nil {
		t.Error("redis is down: want an error at start")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "agents.jsonl"), []byte(`{"id":"agt_a","last_seen":"2999-01-01T00:00:00Z"}`+"\n"+`{"id":"agt_b","la`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _, err := (agents.File{Dir: dir}).Load(); err != nil || len(got) != 1 {
		t.Errorf("cut line: %v, %v", got, err)
	}
}

func TestFileRetentionAndPrune(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := agents.File{Dir: dir, Retention: time.Hour}
	now := time.Now()
	oldAgent := agents.Agent{ID: "agt_old", LastSeen: now.Add(-2 * time.Hour)}
	newAgent := agents.Agent{ID: "agt_new", LastSeen: now}
	oldEvent := agents.Event{ID: "ev_old", Kind: agents.Request, Time: now.Add(-2 * time.Hour)}
	newEvent := agents.Event{ID: "ev_new", Kind: agents.Request, Time: now}
	if err := store.Save([]agents.Agent{oldAgent, newAgent}, []agents.Event{oldEvent, newEvent}); err != nil {
		t.Fatal(err)
	}
	gotAgents, gotEvents, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(gotAgents) != 1 || gotAgents[0].ID != newAgent.ID {
		t.Errorf("load agents = %+v", gotAgents)
	}
	if len(gotEvents) != 1 || gotEvents[0].ID != newEvent.ID {
		t.Errorf("load events = %+v", gotEvents)
	}
	if err := store.Prune(now); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "ev_old") || !strings.Contains(string(data), "ev_new") {
		t.Errorf("events after prune: %s", data)
	}
	// A second prune has nothing to remove and keeps the file.
	if err := store.Prune(now); err != nil {
		t.Fatal(err)
	}
	if again, err := os.ReadFile(filepath.Join(dir, "events.jsonl")); err != nil || string(again) != string(data) {
		t.Errorf("second prune changed events: %v %q", err, again)
	}
}

func TestRedisRetentionAndPrune(t *testing.T) {
	t.Parallel()
	mini := miniredis.RunT(t)
	store, err := agents.NewRedisWithRetention("redis://"+mini.Addr(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now()
	oldAgent := agents.Agent{ID: "agt_old", LastSeen: now.Add(-2 * time.Hour)}
	newAgent := agents.Agent{ID: "agt_new", LastSeen: now}
	oldEvent := agents.Event{ID: "ev_old", Kind: agents.Request, Time: now.Add(-2 * time.Hour)}
	newEvent := agents.Event{ID: "ev_new", Kind: agents.Request, Time: now}
	if err := store.Save([]agents.Agent{oldAgent, newAgent}, []agents.Event{oldEvent, newEvent}); err != nil {
		t.Fatal(err)
	}
	gotAgents, gotEvents, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(gotAgents) != 1 || gotAgents[0].ID != newAgent.ID {
		t.Errorf("load agents = %+v", gotAgents)
	}
	if len(gotEvents) != 1 || gotEvents[0].ID != newEvent.ID {
		t.Errorf("load events = %+v", gotEvents)
	}
	if ttl := mini.TTL("slow_cooker:agent:" + newAgent.ID); ttl <= 0 || ttl > time.Hour {
		t.Errorf("agent ttl = %s", ttl)
	}
	if err := store.Prune(now); err != nil {
		t.Fatal(err)
	}
	raw, err := mini.List("slow_cooker:events")
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 1 || !strings.Contains(raw[0], "ev_new") {
		t.Errorf("events after prune = %v", raw)
	}
}

func TestFileSavePartialFailure(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// A directory where the events file should be makes the events append fail.
	if err := os.Mkdir(filepath.Join(dir, "events.jsonl"), 0o700); err != nil {
		t.Fatal(err)
	}
	store := agents.File{Dir: dir, Retention: time.Hour}
	a := agents.Agent{ID: "agt_1", LastSeen: time.Now()}
	events := []agents.Event{{ID: "ev_1", Kind: agents.Request, Time: time.Now()}}
	err := store.Save([]agents.Agent{a}, events)
	var partial *agents.SaveError
	if !errors.As(err, &partial) || partial.Agents || !partial.Events {
		t.Fatalf("save error = %v, want events-only SaveError", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "agents.jsonl"))
	if err != nil || !strings.Contains(string(data), a.ID) {
		t.Errorf("agents were not saved: %v %s", err, data)
	}
	if err := os.Remove(filepath.Join(dir, "events.jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(nil, events); err != nil {
		t.Fatal(err)
	}
	_, got, err := store.Load()
	if err != nil || len(got) != 1 || got[0].ID != "ev_1" {
		t.Errorf("events after retry = %+v, %v", got, err)
	}
}

type retryStore struct {
	mu         sync.Mutex
	allow      bool
	failed     chan struct{}
	once       sync.Once
	saves      [][2]int // agents, events per Save call
	savedEvent int
}

func (s *retryStore) Load() ([]agents.Agent, []agents.Event, error) { return nil, nil, nil }
func (s *retryStore) Close() error                                  { return nil }

func (s *retryStore) Save(as []agents.Agent, evs []agents.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saves = append(s.saves, [2]int{len(as), len(evs)})
	if len(evs) > 0 && !s.allow {
		s.once.Do(func() { close(s.failed) })
		return &agents.SaveError{Err: errors.New("events disk full"), Events: true}
	}
	s.savedEvent += len(evs)
	return nil
}

func TestTrackerRetriesOnlyFailedHalf(t *testing.T) {
	t.Parallel()
	store := &retryStore{failed: make(chan struct{})}
	tr, err := agents.New(secret, store, canaries)
	if err != nil {
		t.Fatal(err)
	}
	tr.Trap("6.6.6.6", "bot", time.Hour, "env", "GET /.env")
	select {
	case <-store.failed:
	case <-time.After(5 * time.Second):
		t.Fatal("the first flush never ran")
	}
	store.mu.Lock()
	store.allow = true
	store.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for {
		store.mu.Lock()
		done := store.savedEvent == 1
		saves := append([][2]int(nil), store.saves...)
		store.mu.Unlock()
		if done {
			if len(saves) < 2 || saves[0][0] == 0 || saves[0][1] == 0 {
				t.Fatalf("saves = %v", saves)
			}
			for i, s := range saves[1:] {
				if s[0] != 0 || s[1] != 1 {
					t.Errorf("retry %d saved %d agents and %d events, want 0 and 1", i+1, s[0], s[1])
				}
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("events were never retried: saves = %v", saves)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.savedEvent != 1 {
		t.Errorf("saved %d events, want 1", store.savedEvent)
	}
}

func TestRedisSyncsAgentsAcrossInstances(t *testing.T) {
	t.Parallel()
	mini := miniredis.RunT(t)
	open := func() *agents.Tracker {
		store, err := agents.NewRedis("redis://" + mini.Addr())
		if err != nil {
			t.Fatal(err)
		}
		tr, err := agents.New(secret, store, canaries)
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	a, b := open(), open()
	defer a.Close()
	defer b.Close()
	id := a.Trap("8.8.4.4", "remote-bot", time.Hour, "env", "GET /.env").ID
	deadline := time.Now().Add(6 * time.Second)
	for !b.Trapped("8.8.4.4", "remote-bot") {
		if time.Now().After(deadline) {
			t.Fatal("second instance never learned the trapped client")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, ok := b.Agent(id); !ok {
		t.Errorf("remote agent %s is missing", id)
	}
	if !b.IsCanary(world(id).DBPassword) {
		t.Error("second instance does not know the remote canary")
	}
}
