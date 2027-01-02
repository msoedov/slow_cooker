// Package agents remembers who fell into the trap. Every read is served from memory;
// the store is written in the background, so its latency never reaches a request.
package agents

import (
	"cmp"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/msoedov/slow_cooker/internal/metrics"
)

const (
	maxAgents  = 50_000
	maxEvents  = 10_000
	maxDetail  = 512
	flushEvery = 2 * time.Second
	Retention  = 30 * 24 * time.Hour
)

type Agent struct {
	ID            string    `json:"id"`
	IP            string    `json:"ip"`
	Client        string    `json:"client"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	TrappedUntil  time.Time `json:"trapped_until"`
	Hits          int       `json:"hits"`
	WastedMS      int64     `json:"wasted_ms"`
	ReleasedUntil time.Time `json:"released_until,omitempty"`
	Framework     string    `json:"framework,omitempty"`
	Tool          string    `json:"tool,omitempty"`
	LoginFails    int       `json:"login_fails"`
	LoggedIn      bool      `json:"logged_in"`
	LinkedTo      []string  `json:"linked_to,omitempty"`
	Seen          []string  `json:"seen,omitempty"` // rules this agent has hit
}

type Event struct {
	ID     string    `json:"id"`
	Kind   string    `json:"kind"`
	Agent  string    `json:"agent"`
	IP     string    `json:"ip"`
	Client string    `json:"client"`
	Time   time.Time `json:"time"`
	Rule   string    `json:"rule,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

const (
	Observed   = "observed"
	Trapped    = "trapped"
	Request    = "request"
	Login      = "login"
	Canary     = "canary_reused"
	SSHLogin   = "ssh_login"
	SSHCommand = "ssh_command"
)

type Stats struct {
	Agents   int   `json:"agents"`
	Hits     int64 `json:"hits"`
	WastedMS int64 `json:"wasted_ms"`
	// Counted since the server started, unlike the totals above.
	Kinds map[string]int64 `json:"events_since_start"`
	Rules map[string]int64 `json:"rules_since_start"`
}

type Store interface {
	Load() ([]Agent, []Event, error)
	Save([]Agent, []Event) error
	Close() error
}

type Tracker struct {
	OnEvent func(Event)

	secret   []byte
	canaries func(agentID string) []string
	store    Store

	// Decide reads these for every visitor, so they must never wait for mu.
	trapped  sync.Map // agent id to time.Time
	released sync.Map // agent id to time.Time
	canary   sync.Map // secret to agent id

	mu        sync.RWMutex
	agents    map[string]*Agent
	events    []Event
	hits      int64
	wasted    int64
	kinds     map[string]int64
	rules     map[string]int64
	dirty     map[string]bool
	pending   []Event
	stop      chan struct{}
	done      chan struct{}
	stopWatch func()
}

// New loads saved state. canaries lists the fake secrets shown to an agent.
func New(secret []byte, store Store, canaries func(string) []string) (*Tracker, error) {
	t := &Tracker{
		secret: secret, store: store, canaries: canaries, OnEvent: func(Event) {},
		agents: map[string]*Agent{}, dirty: map[string]bool{},
		kinds: map[string]int64{}, rules: map[string]int64{},
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	saved, events, err := store.Load()
	if err != nil {
		return nil, err
	}
	for _, a := range saved {
		t.add(&a)
		t.hits += int64(a.Hits)
		t.wasted += a.WastedMS
	}
	t.events = events[max(0, len(events)-maxEvents):]
	if w, ok := store.(interface {
		Watch(func(Agent)) (func(), error)
	}); ok {
		stop, err := w.Watch(t.merge)
		if err != nil {
			slog.Warn("store sync failed", "err", err)
		} else {
			t.stopWatch = stop
		}
	}
	go t.flushLoop()
	return t, nil
}

// merge folds an agent saved by another instance into this one. Totals only grow
// by the difference, so replaying the same state does not double count.
func (t *Tracker) merge(in Agent) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.agents[in.ID]
	if a == nil {
		cp := in
		t.add(&cp)
		t.hits += int64(in.Hits)
		t.wasted += in.WastedMS
		return
	}
	if d := int64(in.Hits) - int64(a.Hits); d > 0 {
		a.Hits = in.Hits
		t.hits += d
	}
	if d := in.WastedMS - a.WastedMS; d > 0 {
		a.WastedMS = in.WastedMS
		t.wasted += d
	}
	if in.TrappedUntil.After(a.TrappedUntil) {
		a.TrappedUntil = in.TrappedUntil
		t.trapped.Store(a.ID, a.TrappedUntil)
	}
	if in.LastSeen.After(a.LastSeen) {
		a.LastSeen = in.LastSeen
	}
}

func (t *Tracker) add(a *Agent) {
	if len(t.agents) >= maxAgents {
		t.evict()
	}
	t.agents[a.ID] = a
	t.trapped.Store(a.ID, a.TrappedUntil)
	if !a.ReleasedUntil.IsZero() {
		t.released.Store(a.ID, a.ReleasedUntil)
	}
	for _, c := range t.canaries(a.ID) {
		t.canary.Store(c, a.ID)
	}
}

// evict drops the stalest tenth at once, so a flood of new clients does not sort on every hit.
func (t *Tracker) evict() {
	all := make([]*Agent, 0, len(t.agents))
	for _, a := range t.agents {
		all = append(all, a)
	}
	slices.SortFunc(all, func(a, b *Agent) int { return a.LastSeen.Compare(b.LastSeen) })
	for _, a := range all[:maxAgents/10] {
		delete(t.agents, a.ID)
		t.trapped.Delete(a.ID)
		t.released.Delete(a.ID)
		for _, c := range t.canaries(a.ID) {
			t.canary.Delete(c)
		}
	}
}

// Trapped reports whether this client is still inside its sticky window.
func (t *Tracker) Trapped(ip, client string) bool {
	until, ok := t.trapped.Load(fingerprint(t.secret, ip, client))
	return ok && time.Now().Before(until.(time.Time))
}

// Trap marks the client as an attacker for the sticky window and returns its record.
// rule and detail say what gave the client away.
func (t *Tracker) Trap(ip, client string, sticky time.Duration, rule, detail string) Agent {
	client = clip(client)
	id, now := fingerprint(t.secret, ip, client), time.Now()
	t.mu.Lock()
	a := t.agents[id]
	fresh := a == nil
	if fresh {
		a = &Agent{ID: id, IP: ip, Client: client, FirstSeen: now}
		t.add(a)
	} else if !a.ReleasedUntil.IsZero() {
		a.ReleasedUntil = time.Time{}
		t.released.Delete(id)
	}
	a.LastSeen, a.TrappedUntil = now, now.Add(sticky)
	t.trapped.Store(id, a.TrappedUntil)
	t.dirty[id] = true
	out := *a
	t.mu.Unlock()
	if fresh {
		t.Record(Event{Kind: Trapped, Agent: id, IP: ip, Client: client, Rule: rule, Detail: detail})
	}
	return out
}

// Update edits one agent under the lock and returns the result.
func (t *Tracker) Update(id string, edit func(*Agent)) Agent {
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.agents[id]
	if a == nil {
		return Agent{ID: id}
	}
	edit(a)
	t.trapped.Store(id, a.TrappedUntil)
	if a.ReleasedUntil.IsZero() {
		t.released.Delete(id)
	} else {
		t.released.Store(id, a.ReleasedUntil)
	}
	t.dirty[id] = true
	return *a
}

// Release lets a client out of the trap and, for d, stops rules from catching it again.
// It is meant for false alarms, such as a shared address that also ran a scanner.
func (t *Tracker) Release(id string, d time.Duration) (Agent, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.agents[id]
	if a == nil {
		return Agent{}, false
	}
	now := time.Now()
	a.TrappedUntil = now
	if d > 0 {
		a.ReleasedUntil = now.Add(d)
		t.released.Store(id, a.ReleasedUntil)
	} else {
		a.ReleasedUntil = time.Time{}
		t.released.Delete(id)
	}
	t.dirty[id] = true
	return *a, true
}

// Released reports whether the client was let out and its grace window is still open.
func (t *Tracker) Released(ip, client string) bool {
	until, ok := t.released.Load(fingerprint(t.secret, ip, client))
	return ok && time.Now().Before(until.(time.Time))
}

func (t *Tracker) Hit(id string) Agent {
	return t.Update(id, func(a *Agent) { a.Hits++; t.hits++ })
}

func (t *Tracker) Waste(id string, d time.Duration) {
	t.Update(id, func(a *Agent) { a.WastedMS += d.Milliseconds(); t.wasted += d.Milliseconds() })
}

// IsCanary reports whether secret was made up by us, whoever it was leaked to.
func (t *Tracker) IsCanary(secret string) bool {
	_, ok := t.canary.Load(secret)
	return ok
}

// CheckCanary reports whether secret is one we leaked, and links the two agents
// when it was leaked to somebody else.
func (t *Tracker) CheckCanary(id, secret string) bool {
	found, ok := t.canary.Load(secret)
	if !ok {
		return false
	}
	owner := found.(string)
	t.mu.Lock()
	a := t.agents[id]
	if a == nil {
		t.mu.Unlock()
		return false
	}
	linked := owner != id && !slices.Contains(a.LinkedTo, owner) && len(a.LinkedTo) < 100
	if linked {
		a.LinkedTo = append(slices.Clone(a.LinkedTo), owner)
		t.dirty[id] = true
	}
	ip, client := a.IP, a.Client
	detail := "secret was leaked to " + owner
	if first := t.agents[owner]; first != nil {
		detail += " at " + first.IP
	}
	t.mu.Unlock()
	if linked {
		t.Record(Event{Kind: Canary, Agent: id, IP: ip, Client: client, Detail: detail})
	}
	return true
}

func (t *Tracker) Record(e Event) {
	e.ID, e.Time = NewID("evt"), time.Now()
	e.Detail, e.Client = clip(e.Detail), clip(e.Client)
	t.mu.Lock()
	t.kinds[e.Kind]++
	if e.Rule != "" && (e.Kind == Request || e.Kind == Observed) { // other kinds repeat a request
		t.rules[e.Rule]++
	}
	t.events = append(t.events, e)
	if len(t.events) > 2*maxEvents {
		t.events = slices.Clone(t.events[len(t.events)-maxEvents:])
	}
	if len(t.pending) < maxEvents {
		t.pending = append(t.pending, e)
	}
	t.mu.Unlock()
	t.OnEvent(e)
}

func (t *Tracker) Agents() []Agent {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]Agent, 0, len(t.agents))
	for _, a := range t.agents {
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b Agent) int {
		return cmp.Or(b.LastSeen.Compare(a.LastSeen), cmp.Compare(a.ID, b.ID))
	})
	return out
}

func (t *Tracker) Agent(id string) (Agent, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	a := t.agents[id]
	if a == nil {
		return Agent{}, false
	}
	return *a, true
}

// Events returns the newest first, optionally for one agent.
func (t *Tracker) Events(agent string) []Event {
	return t.EventsBetween(agent, time.Time{}, time.Time{})
}

// EventsBetween returns events newest first, optionally for one agent and inside
// [since, until]. A zero bound is open.
func (t *Tracker) EventsBetween(agent string, since, until time.Time) []Event {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := []Event{}
	for _, e := range slices.Backward(t.events) {
		if agent != "" && e.Agent != agent {
			continue
		}
		if !since.IsZero() && e.Time.Before(since) {
			continue
		}
		if !until.IsZero() && e.Time.After(until) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// IPGroup sums the agents that share one client address.
type IPGroup struct {
	IP       string    `json:"ip"`
	Agents   int       `json:"agents"`
	Trapped  int       `json:"trapped"`
	Hits     int64     `json:"hits"`
	WastedMS int64     `json:"wasted_ms"`
	LastSeen time.Time `json:"last_seen"`
	AgentIDs []string  `json:"agent_ids"`
}

// IPGroups groups agents by IP, newest group first.
func (t *Tracker) IPGroups() []IPGroup {
	all := t.Agents() // sorted by LastSeen, newest first
	now := time.Now()
	index := map[string]int{}
	out := []IPGroup{}
	for _, a := range all {
		i, ok := index[a.IP]
		if !ok {
			i = len(out)
			index[a.IP] = i
			out = append(out, IPGroup{IP: a.IP, LastSeen: a.LastSeen})
		}
		g := &out[i]
		g.Agents++
		if now.Before(a.TrappedUntil) {
			g.Trapped++
		}
		g.Hits += int64(a.Hits)
		g.WastedMS += a.WastedMS
		g.AgentIDs = append(g.AgentIDs, a.ID)
	}
	return out
}

func (t *Tracker) Stats() Stats {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return Stats{len(t.agents), t.hits, t.wasted, maps.Clone(t.kinds), maps.Clone(t.rules)}
}

func (t *Tracker) flushLoop() {
	defer close(t.done)
	tick := time.NewTicker(flushEvery)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			t.flush()
		case <-t.stop:
			t.flush()
			return
		}
	}
}

func (t *Tracker) flush() {
	t.mu.Lock()
	changed := make([]Agent, 0, len(t.dirty))
	for id := range t.dirty {
		if a := t.agents[id]; a != nil {
			changed = append(changed, *a)
		}
	}
	events := t.pending
	t.dirty, t.pending = map[string]bool{}, nil
	t.mu.Unlock()
	if len(changed) == 0 && len(events) == 0 {
		return
	}
	err := t.store.Save(changed, events)
	if err == nil {
		return
	}
	metrics.Add("store_errors", 1)
	slog.Error("store write failed, will retry", "err", err)
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, a := range changed {
		t.dirty[a.ID] = true
	}
	room := max(0, maxEvents-len(t.pending))
	t.pending = append(events[max(0, len(events)-room):], t.pending...)
}

func (t *Tracker) Close() error {
	if t.stopWatch != nil {
		t.stopWatch()
	}
	close(t.stop)
	<-t.done
	return t.store.Close()
}

func clip(s string) string {
	if len(s) > maxDetail {
		return s[:maxDetail]
	}
	return s
}
