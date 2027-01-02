// Package web serves the trap to attackers and the control API to operators.
package web

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/msoedov/slow_cooker/internal/agents"
	"github.com/msoedov/slow_cooker/internal/bait"
	"github.com/msoedov/slow_cooker/internal/lure"
	"github.com/msoedov/slow_cooker/internal/metrics"
	"github.com/msoedov/slow_cooker/internal/rules"
	"github.com/msoedov/slow_cooker/internal/tarpit"
)

const (
	maxBody        = 64 << 10
	loginsToGiveIn = 4 // a wrong password starts to work after this many failures
	errorsAfter    = 3 // the first answers, and the first from each bait, are always good
	writeTimeout   = 30 * time.Second
)

type Guard struct {
	Rules   *rules.Set
	Tracker *agents.Tracker
	Trusted []netip.Prefix // proxies whose X-Forwarded-For we believe
	Sticky  time.Duration
	Observe bool
}

// clientIP takes the last forwarded address that is not one of our proxies.
// Anything further left was written by the client.
func (g *Guard) clientIP(r *http.Request) netip.Addr {
	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	ip := addr.Addr().Unmap()
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && rules.Contains(g.Trusted, ip); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		ip = next.Unmap()
	}
	return ip
}

// Decide answers a proxy's subrequest: 204 means pass to the app, 403 means send to the trap.
// It reads memory only.
func (g *Guard) Decide(w http.ResponseWriter, r *http.Request) {
	uri, method := r.Header.Get("X-Forwarded-Uri"), r.Header.Get("X-Forwarded-Method")
	if uri == "" {
		http.Error(w, "X-Forwarded-Uri is missing", http.StatusBadRequest)
		return
	}
	ip, path, client := g.clientIP(r), rules.Clean(uri), r.UserAgent()
	if g.Rules.Allowed(ip, path) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	secret := authSecret(r)
	canary := secret != "" && g.Tracker.IsCanary(secret)
	// A released client gets its grace window even if a rule would match again;
	// a leaked secret still gives it away while it reuses the canary.
	if !g.Observe && !canary && g.Tracker.Released(ip.String(), client) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	id := ""
	if rule := g.Rules.Match(method, path, rules.Query(uri), client); rule != nil {
		id = rule.ID
	} else if canary {
		id = "canary"
	} else if !g.Observe && g.Tracker.Trapped(ip.String(), client) {
		id = "sticky"
	}
	if id == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("X-Cooker-Rule", id)
	if g.Observe {
		g.Tracker.Record(agents.Event{Kind: agents.Observed, IP: ip.String(), Client: client, Rule: id, Detail: method + " " + uri})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	g.Tracker.Trap(ip.String(), client, g.Sticky, id, method+" "+uri)
	w.WriteHeader(http.StatusForbidden)
}

type Trap struct {
	Guard
	Pit       *tarpit.Pit
	ErrorRate float64
	World     func(agentID string) bait.World
	Lure      Lure
	lastFull  atomic.Int64
}

// warnFull logs at most once a minute, because a full trap turns away many clients.
func (t *Trap) warnFull(ip string) {
	now, last := time.Now().Unix(), t.lastFull.Load()
	if now-last >= 60 && t.lastFull.CompareAndSwap(last, now) {
		slog.Warn("trap is full, answering 503 at once", "held", t.Pit.Held(), "ip", ip)
	}
}

// Lure decides how often responses carry instructions for AI agents.
type Lure struct {
	Catalog lure.Catalog
	Secret  []byte
	Headers bool
	Body    bool
	Rate    float64
}

// apply rewrites a response for this hit of this agent.
// It also names the goal, or gives "none".
func (l Lure) apply(resp bait.Response, agent agents.Agent) (bait.Response, string) {
	if !l.Headers && !l.Body {
		return resp, "none"
	}
	scene := l.Catalog.Scene(l.Secret, agent.ID, agent.Hits)
	if !scene.Chance(l.Rate) {
		return resp, "none"
	}
	if resp.Outage && l.Body {
		resp.Status, resp.Header, resp.Body = scene.Refusal()
	}
	if l.Headers {
		scene.Headers(resp.Header)
	}
	if l.Body && !resp.Exact {
		resp.Body = scene.Body(resp.Header.Get("Content-Type"), resp.Body)
	}
	return resp, scene.Goal()
}

func (t *Trap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip, path, client := t.clientIP(r), rules.Clean(r.URL.EscapedPath()), r.UserAgent()
	rule := t.Rules.Match(r.Method, path, r.URL.RawQuery, client)
	if t.Observe && rule != nil {
		t.Tracker.Record(agents.Event{Kind: agents.Observed, IP: ip.String(), Client: client, Rule: rule.ID, Detail: r.Method + " " + r.RequestURI})
	}
	if t.Observe || t.Rules.Allowed(ip, path) {
		http.NotFound(w, r)
		return
	}
	if !t.Pit.Enter() {
		metrics.Add("trap_full", 1)
		t.warnFull(ip.String())
		noStore(w.Header())
		w.Header().Set("Retry-After", "60")
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	defer t.Pit.Leave()

	ruleID := ""
	if rule != nil {
		ruleID = rule.ID
	}
	id := t.Tracker.Trap(ip.String(), client, t.Sticky, ruleID, r.Method+" "+r.RequestURI).ID
	agent := t.Tracker.Hit(id)
	start := time.Now()
	defer func() { t.Tracker.Waste(id, time.Since(start)) }()

	t.Tracker.Record(agents.Event{Kind: agents.Request, Agent: id, IP: agent.IP, Client: client, Rule: ruleID, Detail: r.Method + " " + r.RequestURI})
	control := http.NewResponseController(w)
	control.SetReadDeadline(start.Add(writeTimeout))
	body, err := readBody(w, r)
	if err != nil {
		return
	}
	control.SetReadDeadline(time.Time{})
	resp, goal := t.Lure.apply(t.respond(r, rule, agent, path, body), agent)
	sent := int64(0)
	defer func() {
		held := time.Since(start)
		t.Tracker.Done(id, resp.Status, sent, held, goal, ruleID, r.Method+" "+r.RequestURI)
		slog.Info("request done", "agent", id, "ip", agent.IP, "rule", ruleID, "path", clip(r.RequestURI), "status", resp.Status,
			"sent", sent, "held", held.Round(time.Millisecond), "lure", goal)
	}()
	t.send(w, r, &resp, &sent)
}

func clip(s string) string { return s[:min(len(s), 200)] }

func (t *Trap) respond(r *http.Request, rule *rules.Rule, agent agents.Agent, path string, body []byte) bait.Response {
	secret := authSecret(r)
	known := secret != "" && t.Tracker.CheckCanary(agent.ID, secret)
	if rule != nil && rule.Content != nil {
		return bait.Response{Status: 200, Header: http.Header{"Content-Type": {http.DetectContentType(rule.Content)}}, Body: rule.Content, Exact: true}
	}
	req := bait.Request{
		Method: r.Method, Path: path, RawPath: r.URL.Path, Body: body, Bait: "outage",
		NewJob: bait.JobID(time.Now(), agents.NewID("x")[2:20]), Now: time.Now(), World: t.World(agent.ID), Moves: r.URL.Query().Get("moves"),
		Route: r.URL.Query().Get("rest_route"),
	}
	if rule != nil {
		req.Bait = rule.Bait
	}
	if name, kind := bait.Product(req.Bait); kind != "" {
		agent = t.Tracker.Update(agent.ID, func(a *agents.Agent) {
			if kind == "framework" && a.Framework == "" {
				a.Framework = name
			}
			if kind == "tool" && a.Tool == "" {
				a.Tool = name
			}
		})
		if agent.Framework != name && agent.Tool != name {
			return bait.NotFound()
		}
	}
	if user, password, ok := login(r, req.Bait, body); ok && !agent.LoggedIn {
		known = t.Tracker.CheckCanary(agent.ID, password) || known
		agent = t.Tracker.Update(agent.ID, func(a *agents.Agent) {
			a.LoginFails++
			a.LoggedIn = known || a.LoginFails > loginsToGiveIn
		})
		req.JustIn = agent.LoggedIn
		t.Tracker.Record(agents.Event{Kind: agents.Login, Agent: agent.ID, IP: agent.IP, Client: agent.Client, Rule: rule.ID, Detail: "user=" + user})
	}
	first := rule != nil && !slices.Contains(agent.Seen, rule.ID)
	if first {
		agent = t.Tracker.Update(agent.ID, func(a *agents.Agent) { a.Seen = append(slices.Clone(a.Seen), rule.ID) })
	}
	req.Framework, req.Tool, req.LoggedIn = agent.Framework, agent.Tool, agent.LoggedIn
	resp := bait.Respond(req)
	if resp.Blob == nil && !resp.Job && !req.JustIn && !first && agent.Hits > errorsAfter && rand.Float64() < t.ErrorRate {
		req.Method, req.Bait = http.MethodGet, "outage"
		return bait.Respond(req)
	}
	return resp
}

// noStore keeps caches, crawlers and shared proxies from storing fake secrets and lures.
func noStore(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow")
}

// send writes the response slowly. It updates the status and counts the bytes for the log.
func (t *Trap) send(w http.ResponseWriter, r *http.Request, resp *bait.Response, sent *int64) {
	offset, length := int64(0), int64(len(resp.Body))
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	noStore(w.Header())
	if resp.Blob != nil {
		size := resp.Blob.Size
		length = size
		if rng, ok, unsatisfiable := parseRange(r.Header.Get("Range"), size); ok {
			if unsatisfiable {
				resp.Status = http.StatusRequestedRangeNotSatisfiable
				w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(size, 10))
				w.Header().Set("Content-Length", "0")
				w.WriteHeader(resp.Status)
				return
			}
			offset, length, resp.Status = rng.start, rng.length, http.StatusPartialContent
			w.Header().Set("Content-Range", "bytes "+strconv.FormatInt(offset, 10)+"-"+strconv.FormatInt(offset+length-1, 10)+"/"+strconv.FormatInt(size, 10))
		}
	}
	w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
	w.WriteHeader(resp.Status)
	control := http.NewResponseController(w)
	write := func(p []byte) error {
		control.SetWriteDeadline(time.Now().Add(writeTimeout))
		n, err := w.Write(p)
		*sent += int64(n)
		if err != nil {
			return err
		}
		return control.Flush()
	}
	if err := control.Flush(); err != nil || r.Method == http.MethodHead {
		return
	}
	var err error
	if resp.Blob != nil {
		err = t.Pit.File(r.Context(), resp.Blob, offset, length, write)
	} else {
		err = t.Pit.Page(r.Context(), resp.Body, write)
	}
	if err != nil {
		// Cut the connection, so the client sees a broken download and tries again.
		panic(http.ErrAbortHandler)
	}
}

// readBody keeps the first 64 KB. An oversized upload is cut, not refused.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if _, tooBig := errors.AsType[*http.MaxBytesError](err); tooBig {
		return body, nil
	}
	return body, err
}

type httpRange struct{ start, length int64 }

// parseRange reads one byte range. ok is false when the header is absent, malformed
// or asks for several ranges, and the whole body is then served. unsatisfiable is true
// for a well-formed range that lies past the end of the file.
func parseRange(header string, size int64) (r httpRange, ok, unsatisfiable bool) {
	spec, found := strings.CutPrefix(strings.TrimSpace(header), "bytes=")
	if !found || size <= 0 || strings.Contains(spec, ",") {
		return httpRange{}, false, false
	}
	first, last, found := strings.Cut(spec, "-")
	if !found {
		return httpRange{}, false, false
	}
	first, last = strings.TrimSpace(first), strings.TrimSpace(last)
	if first == "" {
		n, err := strconv.ParseInt(last, 10, 64)
		if err != nil || n < 0 {
			return httpRange{}, false, false
		}
		if n == 0 {
			return httpRange{}, true, true
		}
		if n > size {
			n = size
		}
		return httpRange{start: size - n, length: n}, true, false
	}
	start, err := strconv.ParseInt(first, 10, 64)
	if err != nil || start < 0 {
		return httpRange{}, false, false
	}
	if start >= size {
		return httpRange{}, true, true
	}
	end := size - 1
	if last != "" {
		e, err := strconv.ParseInt(last, 10, 64)
		if err != nil || e < start {
			return httpRange{}, false, false
		}
		if e < end {
			end = e
		}
	}
	return httpRange{start: start, length: end - start + 1}, true, false
}

func authSecret(r *http.Request) string {
	if _, password, ok := r.BasicAuth(); ok {
		return password
	}
	if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return token
	}
	return r.Header.Get("X-Api-Key")
}

func login(r *http.Request, name string, body []byte) (user, password string, ok bool) {
	if user, password, ok = r.BasicAuth(); ok && name == "tomcat" {
		return user, password, true
	}
	userField, passField := bait.LoginFields(name)
	if r.Method != http.MethodPost || passField == "" {
		return "", "", false
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return "", "", false
	}
	return form.Get(userField), form.Get(passField), form.Get(passField) != ""
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Debug("api response failed", "err", err)
	}
}
