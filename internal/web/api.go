package web

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/msoedov/slow_cooker/internal/agents"
	"github.com/msoedov/slow_cooker/internal/tarpit"
)

type agentView struct {
	Object string `json:"object"`
	agents.Agent
	Trapped  bool `json:"trapped"`
	Released bool `json:"released"`
}

type eventView struct {
	Object string `json:"object"`
	agents.Event
}

func viewAgent(a agents.Agent) agentView {
	now := time.Now()
	return agentView{"agent", a, now.Before(a.TrappedUntil), now.Before(a.ReleasedUntil)}
}

// Control serves the decide endpoint and the API. It must not be reachable from the internet.
func Control(g *Guard, pit *tarpit.Pit, token string, extra map[string]http.Handler) http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /api/v1/agents", func(w http.ResponseWriter, r *http.Request) {
		list(w, r, g.Tracker.Agents(), func(a agents.Agent) string { return a.ID }, func(a agents.Agent) any { return viewAgent(a) })
	})
	api.HandleFunc("GET /api/v1/agents/{id}", func(w http.ResponseWriter, r *http.Request) {
		a, ok := g.Tracker.Agent(r.PathValue("id"))
		if !ok {
			fail(w, http.StatusNotFound, "no such agent")
			return
		}
		writeJSON(w, http.StatusOK, viewAgent(a))
	})
	api.HandleFunc("POST /api/v1/agents/{id}/release", func(w http.ResponseWriter, r *http.Request) {
		// The grace window keeps rules from trapping a false positive again right away.
		a, ok := g.Tracker.Release(r.PathValue("id"), g.Sticky)
		if !ok {
			fail(w, http.StatusNotFound, "no such agent")
			return
		}
		writeJSON(w, http.StatusOK, viewAgent(a))
	})
	api.HandleFunc("GET /api/v1/events", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		since, err := parseTime(q.Get("since"))
		if err != nil {
			fail(w, http.StatusBadRequest, "since: "+err.Error())
			return
		}
		until, err := parseTime(q.Get("until"))
		if err != nil {
			fail(w, http.StatusBadRequest, "until: "+err.Error())
			return
		}
		if !since.IsZero() && !until.IsZero() && since.After(until) {
			fail(w, http.StatusBadRequest, "since must not be after until")
			return
		}
		events := g.Tracker.EventsBetween(q.Get("agent"), since, until)
		list(w, r, events, func(e agents.Event) string { return e.ID }, func(e agents.Event) any { return eventView{"event", e} })
	})
	api.HandleFunc("GET /api/v1/ips", func(w http.ResponseWriter, r *http.Request) {
		list(w, r, g.Tracker.IPGroups(), func(v agents.IPGroup) string { return v.IP }, func(v agents.IPGroup) any {
			return struct {
				Object string `json:"object"`
				agents.IPGroup
			}{"ip_group", v}
		})
	})
	api.HandleFunc("GET /api/v1/stats", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, struct {
			Object string `json:"object"`
			agents.Stats
			Held int64 `json:"held_connections"`
		}{"stats", g.Tracker.Stats(), pit.Held()})
	})
	for route, h := range extra {
		api.Handle(route, h)
	}

	apiAuth := func(r *http.Request) bool {
		return token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) == 1
	}
	// Decide uses its own header, because Authorization may carry a leaked canary secret.
	decideAuth := func(r *http.Request) bool {
		return token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Cooker-Token")), []byte(token)) == 1
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/decide", func(w http.ResponseWriter, r *http.Request) {
		// When a token is set, the proxy must send it too, so an exposed control port
		// cannot be used to probe rules or create trapped clients.
		if !decideAuth(r) {
			fail(w, http.StatusUnauthorized, "missing or wrong decision token")
			return
		}
		g.Decide(w, r)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !apiAuth(r) {
			fail(w, http.StatusUnauthorized, "missing or wrong token")
			return
		}
		api.ServeHTTP(w, r)
	})
	return mux
}

func fail(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"message": message}})
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	tm, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, errors.New("time must be RFC3339, such as 2026-01-01T12:00:00Z")
	}
	return tm, nil
}

// list pages the way Stripe does: limit plus starting_after.
func list[T any](w http.ResponseWriter, r *http.Request, items []T, id func(T) string, view func(T) any) {
	limit := 20
	if s := r.URL.Query().Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 100 {
			fail(w, http.StatusBadRequest, "limit must be between 1 and 100")
			return
		}
		limit = n
	}
	if after := r.URL.Query().Get("starting_after"); after != "" {
		i := slices.IndexFunc(items, func(v T) bool { return id(v) == after })
		if i < 0 {
			fail(w, http.StatusBadRequest, "starting_after does not exist")
			return
		}
		items = items[i+1:]
	}
	more := len(items) > limit
	data := []any{}
	for _, v := range items[:min(limit, len(items))] {
		data = append(data, view(v))
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": data, "has_more": more})
}
