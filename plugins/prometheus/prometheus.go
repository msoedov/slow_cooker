// Package prometheus serves metrics in the Prometheus text format.
package prometheus

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/msoedov/slow_cooker/internal/agents"
	"github.com/msoedov/slow_cooker/internal/metrics"
	"github.com/msoedov/slow_cooker/plugins"
)

func init() { plugins.Register("prometheus", start) }

func start(h plugins.Host) (plugins.Plugin, error) {
	route := "/metrics"
	if v, ok := h.Options["path"]; ok {
		s, isText := v.(string)
		if !isText || !strings.HasPrefix(s, "/") || strings.ContainsAny(s, " {}") {
			return plugins.Plugin{}, fmt.Errorf("prometheus: path must be a string that starts with /")
		}
		route = s
	}
	var mu sync.Mutex
	counts := map[string]int64{}
	outcomes := map[string]int64{}
	return plugins.Plugin{
		Route: route,
		OnEvent: func(e agents.Event) {
			mu.Lock()
			defer mu.Unlock()
			counts[fmt.Sprintf("kind=%q,rule=%q", e.Kind, e.Rule)]++
			if e.Kind == agents.RequestDone {
				outcomes[fmt.Sprintf("goal=%q,rule=%q,status=%q", e.Goal, e.Rule, strconv.Itoa(e.Status))]++
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			s := h.Stats()
			fmt.Fprintf(w, "# TYPE slow_cooker_agents gauge\nslow_cooker_agents %d\n", s.Agents)
			fmt.Fprintf(w, "# TYPE slow_cooker_held_connections gauge\nslow_cooker_held_connections %d\n", h.Held())
			fmt.Fprintf(w, "# TYPE slow_cooker_hits_total counter\nslow_cooker_hits_total %d\n", s.Hits)
			fmt.Fprintf(w, "# TYPE slow_cooker_wasted_seconds_total counter\nslow_cooker_wasted_seconds_total %.3f\n", float64(s.WastedMS)/1000)
			fmt.Fprint(w, "# TYPE slow_cooker_wasted_seconds_by_goal counter\n")
			for _, goal := range slices.Sorted(maps.Keys(s.Goals)) {
				fmt.Fprintf(w, "slow_cooker_wasted_seconds_by_goal{goal=%q} %.3f\n", goal, float64(s.Goals[goal])/1000)
			}
			snap := metrics.Snapshot()
			for _, m := range []struct{ key, name, kind string }{
				{"alert_failed", "slow_cooker_alert_failed_total", "counter"},
				{"alert_skipped", "slow_cooker_alert_skipped_total", "counter"},
				{"store_errors", "slow_cooker_store_errors_total", "counter"},
				{"trap_full", "slow_cooker_trap_full_total", "counter"},
				{"ssh_sessions", "slow_cooker_ssh_sessions_total", "counter"},
				{"ssh_rejected", "slow_cooker_ssh_rejected_total", "counter"},
				{"ssh_active", "slow_cooker_ssh_active", "gauge"},
			} {
				fmt.Fprintf(w, "# TYPE %s %s\n%s %d\n", m.name, m.kind, m.name, snap[m.key])
			}
			fmt.Fprint(w, "# TYPE slow_cooker_events_total counter\n")
			mu.Lock()
			defer mu.Unlock()
			for _, labels := range slices.Sorted(maps.Keys(counts)) {
				fmt.Fprintf(w, "slow_cooker_events_total{%s} %d\n", labels, counts[labels])
			}
			fmt.Fprint(w, "# TYPE slow_cooker_request_outcomes_total counter\n")
			for _, labels := range slices.Sorted(maps.Keys(outcomes)) {
				fmt.Fprintf(w, "slow_cooker_request_outcomes_total{%s} %d\n", labels, outcomes[labels])
			}
		}),
	}, nil
}
