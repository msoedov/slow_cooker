package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/msoedov/slow_cooker/internal/agents"
	"github.com/msoedov/slow_cooker/internal/bait"
	"github.com/msoedov/slow_cooker/internal/lure"
	"github.com/msoedov/slow_cooker/internal/metrics"
	"github.com/msoedov/slow_cooker/internal/rules"
	"github.com/msoedov/slow_cooker/internal/tarpit"
	"github.com/msoedov/slow_cooker/internal/web"
	"github.com/msoedov/slow_cooker/plugins"
	_ "github.com/msoedov/slow_cooker/plugins/prometheus"
)

var secret = []byte("0123456789abcdef0123456789abcdef")

func world(id string) bait.World { return bait.NewWorld(secret, id, "ssh.example.com:2222") }

func canaries(id string) []string { return world(id).Secrets() }

func tracker(t *testing.T, store agents.Store) *agents.Tracker {
	t.Helper()
	tr, err := agents.New(secret, store, canaries)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

type site struct {
	trap, control string
	tracker       *agents.Tracker
	pit           *tarpit.Pit
}

func start(t *testing.T, edit func(*web.Trap)) site {
	t.Helper()
	groups := append([]string{"django", "guesses"}, rules.SafeGroups...)
	set, err := rules.Compile([]rules.Rule{{ID: "own", Path: []string{"/customers.csv"}, Content: []byte("id,name\n1,Anna\n")}}, groups,
		rules.Allow{IP: []string{"9.9.9.9"}, Path: []string{"/.well-known/*"}})
	if err != nil {
		t.Fatal(err)
	}
	tr := tracker(t, agents.Memory{})
	trap := &web.Trap{
		Guard: web.Guard{Rules: set, Tracker: tr, Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, Sticky: time.Minute},
		Pit:   &tarpit.Pit{Rate: 64, MaxHold: time.Minute, Limit: 100}, World: world,
	}
	if edit != nil {
		edit(trap)
	}
	p, err := plugins.Start("prometheus", plugins.Host{Stats: tr.Stats, Held: trap.Pit.Held})
	if err != nil {
		t.Fatal(err)
	}
	tr.OnEvent = p.OnEvent
	a := httptest.NewServer(trap)
	b := httptest.NewServer(web.Control(&trap.Guard, trap.Pit, "tok", map[string]http.Handler{p.Route: p.Handler}))
	t.Cleanup(func() { a.Close(); b.Close(); tr.Close() })
	return site{a.URL, b.URL, tr, trap.Pit}
}

func do(t *testing.T, method, url, body string, headers ...string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(data)
}

func TestDecide(t *testing.T) {
	t.Parallel()
	s := start(t, nil)
	const good, bad = "8.8.8.8", "6.6.6.6"
	for i, c := range []struct {
		uri, ip, ua, auth string
		status            int
		rule              string
	}{
		{"/", good, "Mozilla", "", 204, ""},
		{"/", bad, "bot", "", 204, ""},
		{"/.env", bad, "bot", "", 403, "env"},
		{"/", bad, "bot", "", 403, "sticky"},
		{"/", bad, "Mozilla", "", 204, ""},
		{"/", good, "bot", "", 204, ""},
		{"/", "1.2.3.4, " + bad, "bot", "", 403, "sticky"},
		{"/.well-known/x", bad, "bot", "", 204, ""},
		{"/.env", "9.9.9.9", "bot", "", 204, ""},
		{"/api", good, "Mozilla", "Bearer real-token", 204, ""},
		{"", good, "Mozilla", "", 400, ""},
	} {
		resp, _ := do(t, "GET", s.control+"/decide", "", "X-Forwarded-Uri", c.uri, "X-Forwarded-Method", "GET", "X-Forwarded-For", c.ip, "User-Agent", c.ua, "Authorization", c.auth, "X-Cooker-Token", "tok")
		if resp.StatusCode != c.status || resp.Header.Get("X-Cooker-Rule") != c.rule {
			t.Errorf("%d: %+v got %d %q", i, c, resp.StatusCode, resp.Header.Get("X-Cooker-Rule"))
		}
	}
	for _, e := range s.tracker.Events("") {
		if e.Kind == agents.Trapped && (e.Rule != "env" || e.Detail != "GET /.env") {
			t.Errorf("no reason in %+v", e)
		}
	}
	leaked := world(s.tracker.Agents()[0].ID).APIToken
	resp, _ := do(t, "GET", s.control+"/decide", "", "X-Forwarded-Uri", "/api", "X-Forwarded-For", "7.7.7.7", "Authorization", "Bearer "+leaked, "X-Cooker-Token", "tok")
	if resp.StatusCode != 403 || resp.Header.Get("X-Cooker-Rule") != "canary" {
		t.Errorf("a leaked token got %d", resp.StatusCode)
	}
}

func TestDecideNeedsTokenWhenSet(t *testing.T) {
	t.Parallel()
	s := start(t, nil)
	decide := func(token string) int {
		headers := []string{"X-Forwarded-Uri", "/.env", "X-Forwarded-For", "6.6.6.6", "User-Agent", "bot"}
		if token != "" {
			headers = append(headers, "X-Cooker-Token", token)
		}
		resp, _ := do(t, "GET", s.control+"/decide", "", headers...)
		return resp.StatusCode
	}
	if got := decide(""); got != 401 {
		t.Errorf("decide without token = %d, want 401", got)
	}
	if got := decide("wrong"); got != 401 {
		t.Errorf("decide with wrong token = %d, want 401", got)
	}
	if resp, _ := do(t, "GET", s.control+"/healthz", ""); resp.StatusCode != 204 {
		t.Errorf("healthz without token = %d, want 204", resp.StatusCode)
	}
	// Authorization carries a leaked secret, so the decision token travels in its own header.
	if got := decide("tok"); got != 403 {
		t.Errorf("decide with token = %d, want 403", got)
	}
	if resp, _ := do(t, "GET", s.control+"/decide", "", "X-Forwarded-Uri", "/.env", "X-Forwarded-For", "7.7.7.7", "User-Agent", "bot", "Authorization", "Bearer tok"); resp.StatusCode != 401 {
		t.Errorf("a bearer token was accepted on decide: %d", resp.StatusCode)
	}
}

func TestObserveNeverTraps(t *testing.T) {
	t.Parallel()
	s := start(t, func(w *web.Trap) { w.Observe = true })
	for range 2 {
		resp, _ := do(t, "GET", s.control+"/decide", "", "X-Forwarded-Uri", "/.env", "X-Cooker-Token", "tok")
		if resp.StatusCode != 204 {
			t.Errorf("got %d", resp.StatusCode)
		}
	}
	if resp, _ := do(t, "GET", s.trap+"/.env", ""); resp.StatusCode != 404 {
		t.Errorf("trap got %d", resp.StatusCode)
	}
	if n := len(s.tracker.Events("")); n != 3 || len(s.tracker.Agents()) != 0 {
		t.Errorf("%d events, %d agents", n, len(s.tracker.Agents()))
	}
}

func TestOneFrameworkPerAttacker(t *testing.T) {
	t.Parallel()
	s := start(t, nil)
	for _, c := range []struct {
		path   string
		status int
	}{
		{"/wp-login.php", 200}, {"/admin/", 404}, {"/administrator/", 404}, {"/phpmyadmin/", 200}, {"/grafana/login", 404}, {"/jenkins/", 404},
		{"/wp-admin/", 200}, {"/admin.php", 200}, {"/customers.csv", 200}, {"/.well-known/x", 404}, {"/other", 503},
	} {
		if resp, _ := do(t, "GET", s.trap+c.path, ""); resp.StatusCode != c.status {
			t.Errorf("%s = %d, want %d", c.path, resp.StatusCode, c.status)
		}
	}
}

func TestLogin(t *testing.T) {
	t.Parallel()
	s := start(t, nil)
	login := func(ua, password string) int {
		resp, _ := do(t, "POST", s.trap+"/admin/", "username=admin&password="+password, "User-Agent", ua, "Content-Type", "application/x-www-form-urlencoded")
		return resp.StatusCode
	}
	for i, want := range []int{200, 200, 200, 200, 302} {
		if got := login("guesser", "wrong"); got != want {
			t.Errorf("guess %d = %d, want %d", i+1, got, want)
		}
	}
	if _, body := do(t, "GET", s.trap+"/admin/", "", "User-Agent", "guesser"); !strings.Contains(body, "Export all") {
		t.Error("no dashboard after login")
	}
	if resp, body := do(t, "POST", s.trap+"/admin/", "action=export_users", "User-Agent", "guesser"); resp.StatusCode != 202 || !strings.Contains(body, "/backup/jobs/job_") {
		t.Errorf("export = %d %s", resp.StatusCode, body)
	}
	_, env := do(t, "GET", s.trap+"/.env", "", "User-Agent", "thief")
	password := regexp.MustCompile(`ADMIN_PASSWORD=(\S+)`).FindStringSubmatch(env)[1]
	if got := login("friend", password); got != 302 {
		t.Errorf("leaked password = %d", got)
	}
	for _, a := range s.tracker.Agents() {
		if a.Client == "friend" && len(a.LinkedTo) != 1 {
			t.Errorf("friend is linked to %v", a.LinkedTo)
		}
	}
	for _, e := range s.tracker.Events("") {
		if strings.Contains(e.Detail, password) || strings.Contains(e.Detail, "wrong") {
			t.Errorf("password was logged: %+v", e)
		}
	}
}

func TestDownloadIsSlowAndResumes(t *testing.T) {
	t.Parallel()
	s := start(t, nil)
	read := func(rng string, n int) (*http.Response, string) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", s.trap+"/backup.zip", nil)
		if rng != "" {
			req.Header.Set("Range", rng)
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if n == 0 {
			return resp, ""
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(resp.Body, buf); err != nil {
			t.Fatal(err)
		}
		return resp, string(buf)
	}
	began := time.Now()
	resp, whole := read("", 128)
	if resp.StatusCode != 200 || resp.ContentLength < 4_000_000_000 || !strings.HasPrefix(whole, "PK\x03\x04") || time.Since(began) < 900*time.Millisecond {
		t.Errorf("%d, %d bytes, %s", resp.StatusCode, resp.ContentLength, time.Since(began))
	}
	if resp.Header.Get("Cache-Control") != "no-store" || !strings.Contains(resp.Header.Get("X-Robots-Tag"), "noindex") || resp.Header.Get("Accept-Ranges") != "bytes" {
		t.Errorf("headers: %v", resp.Header)
	}
	total := resp.ContentLength // the full backup is too big to read; use the size the server reports
	resp, part := read("bytes=40-", 60)
	if resp.StatusCode != 206 || part != whole[40:100] || !strings.HasPrefix(resp.Header.Get("Content-Range"), "bytes 40-") || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("resume = %d %q", resp.StatusCode, resp.Header.Get("Content-Range"))
	}
	resp, part = read("bytes=40-99", 60)
	if resp.StatusCode != 206 || part != whole[40:100] || resp.ContentLength != 60 || !regexp.MustCompile(`^bytes 40-99/\d+$`).MatchString(resp.Header.Get("Content-Range")) {
		t.Errorf("bounded range = %d %d %q", resp.StatusCode, resp.ContentLength, resp.Header.Get("Content-Range"))
	}
	resp, tail := read("bytes=-5", 5)
	if resp.StatusCode != 206 || len(tail) != 5 || resp.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", total-5, total-1, total) {
		t.Errorf("suffix range = %d %d %q", resp.StatusCode, len(tail), resp.Header.Get("Content-Range"))
	}
	resp, body := read("bytes=9999999999999-", 0)
	if resp.StatusCode != 416 || body != "" || resp.Header.Get("Content-Range") != fmt.Sprintf("bytes */%d", total) || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("past the end = %d %q %v", resp.StatusCode, resp.Header.Get("Content-Range"), resp.Header)
	}
	if resp, _ := read("bytes=-0", 0); resp.StatusCode != 416 {
		t.Errorf("empty suffix = %d", resp.StatusCode)
	}
	for _, ignored := range []string{"bytes=0-1,4-5", "bytes=50-40", "junk", "bytes=a-b"} {
		if resp, _ := read(ignored, 1); resp.StatusCode != 200 {
			t.Errorf("%s = %d, want 200", ignored, resp.StatusCode)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for s.pit.Held() > 0 {
		if time.Now().After(deadline) {
			t.Fatal("connections leak after the client leaves")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if s.tracker.Stats().WastedMS < 900 {
		t.Errorf("wasted %d ms", s.tracker.Stats().WastedMS)
	}
}

func TestEventsWindowAndIPGroups(t *testing.T) {
	t.Parallel()
	s := start(t, nil)
	for _, c := range []struct{ ua, ip string }{
		{"ip-a", "127.0.0.1"},
		{"ip-b", "127.0.0.1"},
		{"ip-c", "5.5.5.5"},
	} {
		do(t, "GET", s.trap+"/.env", "", "User-Agent", c.ua, "X-Forwarded-For", c.ip)
	}
	get := func(path string) (int, map[string]any) {
		t.Helper()
		resp, body := do(t, "GET", s.control+path, "", "Authorization", "Bearer tok")
		var v map[string]any
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatalf("%s: %v in %q", path, err, body)
		}
		return resp.StatusCode, v
	}
	code, page := get("/api/v1/ips?limit=10")
	groups := map[string]map[string]any{}
	for _, v := range page["data"].([]any) {
		g := v.(map[string]any)
		groups[g["ip"].(string)] = g
	}
	if code != 200 || len(groups) != 2 || groups["127.0.0.1"]["agents"] != 2.0 || len(groups["127.0.0.1"]["agent_ids"].([]any)) != 2 || groups["5.5.5.5"]["agents"] != 1.0 || groups["127.0.0.1"]["object"] != "ip_group" {
		t.Errorf("ips: %d %v", code, page)
	}
	var id string
	for _, a := range s.tracker.Agents() {
		if a.Client == "ip-a" {
			id = a.ID
		}
	}
	total := len(s.tracker.Events(id))
	if total == 0 {
		t.Fatal("no events recorded")
	}
	now := time.Now().UTC()
	since := now.Add(-time.Hour).Format(time.RFC3339Nano)
	until := now.Add(time.Hour).Format(time.RFC3339Nano)
	for _, c := range []struct {
		query string
		want  int
		code  int
	}{
		{"", total, 200},
		{"&since=" + since + "&until=" + until, total, 200},
		{"&since=" + now.Add(time.Hour).Format(time.RFC3339Nano), 0, 200},
		{"&until=" + now.Add(-time.Hour).Format(time.RFC3339Nano), 0, 200},
		{"&since=bad", 0, 400},
		{"&since=2026-01-02T00:00:00Z&until=2026-01-01T00:00:00Z", 0, 400},
	} {
		code, page := get("/api/v1/events?agent=" + id + c.query)
		if code != c.code {
			t.Errorf("%q: code = %d, want %d", c.query, code, c.code)
			continue
		}
		if c.code == 200 && len(page["data"].([]any)) != c.want {
			t.Errorf("%q: %d events, want %d", c.query, len(page["data"].([]any)), c.want)
		}
	}
}

func TestTetrisStreams(t *testing.T) {
	t.Parallel()
	s := start(t, func(trap *web.Trap) { trap.Pit.PageTime = 3 * time.Second })
	begin := time.Now()
	res, err := http.Get(s.trap + "/tetris?moves=LLD")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	part := make([]byte, 4096)
	n, err := res.Body.Read(part)
	if err != nil || !strings.HasPrefix(string(part[:n]), "|...") || strings.Contains(string(part[:n]), "anti-bot") {
		t.Errorf("first part = %v %q", err, part[:n])
	}
	rest, err := io.ReadAll(res.Body)
	if err != nil || !strings.Contains(string(rest), "Next: GET /tetris?moves=") {
		t.Errorf("rest = %v %q", err, rest)
	}
	if held := time.Since(begin); held < 2*time.Second {
		t.Errorf("held only %v", held)
	}
}

func TestForwardedForChain(t *testing.T) {
	t.Parallel()
	s := start(t, nil)
	for i, c := range []struct{ forwarded, ip string }{
		{"1.2.3.4", "1.2.3.4"},
		{"9.9.9.9, 1.2.3.4, 127.0.0.1", "1.2.3.4"}, // spoofed left entries and our proxy hop are ignored
		{"1.2.3.4, 127.0.0.1", "1.2.3.4"},
		{"1.2.3.4, junk", "127.0.0.1"}, // a bad hop stops at the proxy we trust
		{"", "127.0.0.1"},
	} {
		ua := fmt.Sprintf("chain-%d", i)
		headers := []string{"User-Agent", ua}
		if c.forwarded != "" {
			headers = append(headers, "X-Forwarded-For", c.forwarded)
		}
		do(t, "GET", s.trap+"/.env", "", headers...)
		found := false
		for _, a := range s.tracker.Agents() {
			if a.Client == ua {
				found = true
				if a.IP != c.ip {
					t.Errorf("%q: ip = %q, want %q", c.forwarded, a.IP, c.ip)
				}
			}
		}
		if !found {
			t.Errorf("%q: no agent recorded", c.forwarded)
		}
	}
}

func TestLimits(t *testing.T) {
	t.Parallel()
	full := start(t, func(w *web.Trap) { w.Pit.Limit = 0 })
	if resp, _ := do(t, "GET", full.trap+"/.env", ""); resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "60" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("full pit = %d %v", resp.StatusCode, resp.Header)
	}
	failing := start(t, func(w *web.Trap) { w.ErrorRate = 1 })
	for i, want := range []int{200, 200, 200, 503} {
		if resp, _ := do(t, "GET", failing.trap+"/.env", ""); resp.StatusCode != want {
			t.Errorf("hit %d = %d, want %d", i+1, resp.StatusCode, want)
		}
	}
	for _, path := range []string{"/.git/config", "/phpmyadmin/"} {
		if resp, _ := do(t, "GET", failing.trap+path, ""); resp.StatusCode != 200 {
			t.Errorf("first visit to %s = %d", path, resp.StatusCode)
		}
	}
	s := start(t, nil)
	if resp, _ := do(t, "POST", s.trap+"/other", strings.Repeat("x", 200_000)); resp.StatusCode != 202 {
		t.Errorf("large body = %d", resp.StatusCode)
	}
	if resp, body := do(t, "HEAD", s.trap+"/backup.zip", ""); resp.StatusCode != 200 || body != "" {
		t.Errorf("HEAD = %d %q", resp.StatusCode, body)
	}
}

func TestAPI(t *testing.T) {
	t.Parallel()
	s := start(t, nil)
	for i := range 3 {
		do(t, "GET", s.trap+"/.env", "", "User-Agent", fmt.Sprintf("bot%d", i))
	}
	decide := func(uri, ip, ua string, extra ...string) *http.Response {
		headers := append([]string{"X-Forwarded-Uri", uri, "X-Forwarded-For", ip, "User-Agent", ua, "X-Cooker-Token", "tok"}, extra...)
		resp, _ := do(t, "GET", s.control+"/decide", "", headers...)
		return resp
	}
	get := func(method, path string) (int, map[string]any) {
		resp, body := do(t, method, s.control+path, "", "Authorization", "Bearer tok")
		var v map[string]any
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatalf("%s: %v in %q", path, err, body)
		}
		return resp.StatusCode, v
	}
	_, page := get("GET", "/api/v1/agents?limit=2")
	data := page["data"].([]any)
	last := data[1].(map[string]any)
	id := last["id"].(string)
	if len(data) != 2 || page["has_more"] != true || !regexp.MustCompile(`^agt_[0-9A-Za-z]{24}$`).MatchString(id) || last["trapped"] != true {
		t.Errorf("first page: %v", page)
	}
	if _, page = get("GET", "/api/v1/agents?limit=2&starting_after="+id); len(page["data"].([]any)) != 1 || page["has_more"] != false {
		t.Errorf("second page: %v", page)
	}
	if _, page = get("GET", "/api/v1/events?agent="+id); len(page["data"].([]any)) != 2 {
		t.Errorf("events: %v", page)
	}
	if code, a := get("POST", "/api/v1/agents/"+id+"/release"); code != 200 || a["trapped"] != false || a["released"] != true {
		t.Errorf("release: %v", a)
	}
	// A released client passes decide even on a bait path, while other clients are still caught.
	if resp := decide("/.env", "127.0.0.1", "bot1"); resp.StatusCode != 204 {
		t.Errorf("released client got %d", resp.StatusCode)
	}
	if resp := decide("/.env", "127.0.0.1", "bot2"); resp.StatusCode != 403 || resp.Header.Get("X-Cooker-Rule") == "" {
		t.Errorf("other client got %d %q", resp.StatusCode, resp.Header.Get("X-Cooker-Rule"))
	}
	// Reusing a leaked secret voids the grace window.
	if resp := decide("/", "127.0.0.1", "bot1", "Authorization", "Bearer "+world(id).DBPassword); resp.StatusCode != 403 || resp.Header.Get("X-Cooker-Rule") != "canary" {
		t.Errorf("released canary reuse got %d %q", resp.StatusCode, resp.Header.Get("X-Cooker-Rule"))
	}
	if _, stats := get("GET", "/api/v1/stats"); stats["agents"] != 3.0 || stats["hits"] != 3.0 {
		t.Errorf("stats: %v", stats)
	}
	for path, want := range map[string]int{"/api/v1/agents/agt_no": 404, "/api/v1/agents?limit=0": 400, "/api/v1/agents?starting_after=x": 400} {
		if code, _ := get("GET", path); code != want {
			t.Errorf("%s = %d", path, code)
		}
	}
	for _, path := range []string{"/api/v1/agents", "/metrics"} {
		if resp, _ := do(t, "GET", s.control+path, "", "Authorization", "Bearer no"); resp.StatusCode != 401 {
			t.Errorf("%s without token = %d", path, resp.StatusCode)
		}
	}
	if _, body := do(t, "GET", s.control+"/metrics", "", "Authorization", "Bearer tok"); !strings.Contains(body, `slow_cooker_events_total{kind="request",rule="env"} 3`) || !strings.Contains(body, "slow_cooker_agents 3") {
		t.Errorf("metrics: %s", body)
	}
	if resp, _ := do(t, "GET", s.trap+"/api/v1/agents", ""); resp.StatusCode != 503 {
		t.Errorf("the API is visible on the trap address: %d", resp.StatusCode)
	}
}

func TestInjection(t *testing.T) {
	t.Parallel()
	catalog, err := lure.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	inject := func(headers, body bool) func(*web.Trap) {
		return func(w *web.Trap) {
			w.Lure = web.Lure{Catalog: catalog, Secret: secret, Headers: headers, Body: body, Rate: 1}
		}
	}
	injected := func(h http.Header) (n int) {
		for name := range h {
			if strings.HasPrefix(name, "X-") && name != "X-Robots-Tag" || name == "Warning" {
				n++
			}
		}
		return n
	}
	both := start(t, inject(true, true))
	resp, env := do(t, "GET", both.trap+"/.env", "")
	if n := injected(resp.Header); n < 3 || n > 5 || !strings.Contains(env, "\n# ") || !strings.Contains(env, "DB_PASSWORD=") {
		t.Errorf("%d headers, body %s", n, env)
	}
	if _, body := do(t, "GET", both.trap+"/customers.csv", ""); body != "id,name\n1,Anna\n" {
		t.Errorf("custom bait was changed: %q", body)
	}
	if _, body := do(t, "GET", both.trap+"/.git/HEAD", ""); body != "ref: refs/heads/main\n" {
		t.Errorf("git file was changed: %q", body)
	}
	statuses := map[int]bool{}
	for range 40 {
		resp, body := do(t, "GET", both.trap+"/other", "")
		statuses[resp.StatusCode] = true
		if resp.StatusCode < 400 || !strings.Contains(body, "<p>") && !strings.Contains(body, "<!--") {
			t.Fatalf("%d %s", resp.StatusCode, body)
		}
	}
	if len(statuses) < 4 {
		t.Errorf("statuses: %v", statuses)
	}
	headers := start(t, inject(true, false))
	if resp, body := do(t, "GET", headers.trap+"/other", ""); injected(resp.Header) < 3 || resp.StatusCode != 503 || !strings.Contains(body, "failover") {
		t.Errorf("headers only: %d %v %s", resp.StatusCode, resp.Header, body)
	}
	off := start(t, inject(false, false))
	if resp, _ := do(t, "GET", off.trap+"/.env", ""); injected(resp.Header) != 0 {
		t.Errorf("off: %v", resp.Header)
	}
	if resp, _ := do(t, "GET", both.control+"/decide", "", "X-Forwarded-Uri", "/shop", "User-Agent", "human", "X-Cooker-Token", "tok"); injected(resp.Header) != 0 {
		t.Errorf("a normal visitor got %v", resp.Header)
	}
}

func TestOperationalMetrics(t *testing.T) {
	t.Parallel()
	full := start(t, func(w *web.Trap) { w.Pit.Limit = 0 })
	before := metrics.Snapshot()["trap_full"]
	if resp, _ := do(t, "GET", full.trap+"/.env", ""); resp.StatusCode != 503 {
		t.Fatalf("full trap = %d", resp.StatusCode)
	}
	if got := metrics.Snapshot()["trap_full"]; got <= before {
		t.Errorf("trap_full = %d, before %d", got, before)
	}
	_, body := do(t, "GET", full.control+"/metrics", "", "Authorization", "Bearer tok")
	for _, want := range []string{
		"# TYPE slow_cooker_alert_failed_total counter",
		"slow_cooker_alert_failed_total ",
		"slow_cooker_alert_skipped_total ",
		"slow_cooker_store_errors_total ",
		"slow_cooker_trap_full_total ",
		"slow_cooker_ssh_sessions_total ",
		"slow_cooker_ssh_rejected_total ",
		"slow_cooker_ssh_active ",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q in:\n%s", want, body)
		}
	}
}
