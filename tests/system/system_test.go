// Package system runs the real binary behind real proxies.
// Set CADDY_BIN and NGINX_BIN to include them; without these the proxy tests are skipped.
package system

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "slow_cooker")
	if err != nil {
		panic(err)
	}
	name := "slow_cooker"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	binary = filepath.Join(dir, name)
	if out, err := exec.Command("go", "build", "-o", binary, "../../cmd/slow_cooker").CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// terminate asks the process to stop. Windows has no SIGTERM, so it kills it.
func terminate(p *os.Process) error {
	if runtime.GOOS == "windows" {
		return p.Kill()
	}
	return p.Signal(syscall.SIGTERM)
}

func launch(t *testing.T, name string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(name, args...)
	log, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = terminate(cmd.Process)
		_ = cmd.Wait()
		log.Close()
		if t.Failed() {
			data, _ := os.ReadFile(log.Name())
			t.Logf("%s log:\n%s", filepath.Base(name), data)
		}
	})
	return cmd
}

func wait(t *testing.T, addr string) {
	t.Helper()
	for range 250 {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s does not answer", addr)
}

type setup struct {
	config, trap, control, app string
	cooker                     *exec.Cmd
}

func start(t *testing.T) setup {
	t.Helper()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/broken" {
			w.WriteHeader(502)
		}
		if r.URL.Path == "/forbidden" {
			w.WriteHeader(403)
		}
		fmt.Fprintf(w, "app %s %s %s", r.Method, r.RequestURI, body)
	}))
	t.Cleanup(app.Close)
	s := setup{config: filepath.Join(t.TempDir(), "c.toml"), trap: freeAddr(t), control: freeAddr(t), app: strings.TrimPrefix(app.URL, "http://")}
	text := fmt.Sprintf("listen = %q\ncontrol = %q\n[allow]\npath = [\"/.well-known/*\"]\n[tarpit]\npage_time = \"1s\"\nerror_rate = 0.0\n[inject]\nbody = false\nrate = 1.0\n", s.trap, s.control)
	if err := os.WriteFile(s.config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	s.cooker = launch(t, binary, "serve", "-c", s.config)
	wait(t, s.trap)
	wait(t, s.control)
	return s
}

func proxyBinary(t *testing.T, env string) string {
	t.Helper()
	bin := os.Getenv(env)
	if bin == "" {
		t.Skip(env + " is not set")
	}
	return bin
}

func snippet(t *testing.T, s setup, kind string) string {
	t.Helper()
	out, err := exec.Command(binary, "caddy", kind, "-c", s.config).Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func caddy(t *testing.T, config string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "Caddyfile")
	if err := os.WriteFile(file, []byte("{\n\tadmin off\n}\n"+config), 0o600); err != nil {
		t.Fatal(err)
	}
	launch(t, proxyBinary(t, "CADDY_BIN"), "run", "--config", file, "--adapter", "caddyfile")
}

func ask(t *testing.T, method, url, ua, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", ua)
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(data)
}

type step struct {
	method, path, ua, body string
	status                 int
	want                   string
}

func check(t *testing.T, base string, steps []step) {
	t.Helper()
	for _, c := range steps {
		if status, body := ask(t, c.method, base+c.path, c.ua, c.body); status != c.status || !strings.Contains(body, c.want) {
			t.Errorf("%s %s (%s) = %d %.200q, want %d %q", c.method, c.path, c.ua, status, body, c.status, c.want)
		}
	}
}

var decideSteps = []step{
	{"GET", "/shop?a=1", "human", "", 200, "app GET /shop?a=1"},
	{"POST", "/orders", "human", "hello", 200, "app POST /orders hello"},
	{"GET", "/forbidden", "human", "", 403, "app GET /forbidden"},
	{"GET", "/.well-known/x", "human", "", 200, "app"},
	{"GET", "/.env?x=1", "bot", "", 200, "DB_PASSWORD"},
	{"GET", "/shop", "bot", "", 503, "failover"},
	{"POST", "/orders", "bot", "hello", 202, "job_"},
	{"GET", "/shop", "human", "", 200, "app GET /shop"},
}

// drips proves the proxy passes a slow download on instead of buffering it.
// It also checks that injected headers reach the client.
func drips(t *testing.T, base string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/backup.zip", nil)
	req.Header.Set("User-Agent", "bot")
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	extra := 0
	for name := range resp.Header {
		if strings.HasPrefix(name, "X-") || name == "Warning" {
			extra++
		}
	}
	if extra < 3 {
		t.Errorf("injected headers are lost in the proxy: %v", resp.Header)
	}
	buf := make([]byte, 40)
	if _, err := io.ReadFull(resp.Body, buf); err != nil || string(buf[:2]) != "PK" {
		t.Errorf("download through the proxy: %q %v", buf, err)
	}
}

func stop(t *testing.T, s setup) {
	t.Helper()
	if err := terminate(s.cooker.Process); err != nil {
		t.Fatal(err)
	}
	if err := s.cooker.Wait(); err != nil {
		t.Errorf("exit after signal: %v", err)
	}
}

func TestCaddyInline(t *testing.T) {
	t.Parallel()
	proxyBinary(t, "CADDY_BIN")
	s, addr := start(t), freeAddr(t)
	caddy(t, fmt.Sprintf("http://%s {\n%s\nhandle {\n\treverse_proxy %s\n}\n}\n", addr, snippet(t, s, "inline"), s.app))
	wait(t, addr)
	check(t, "http://"+addr, []step{
		{"GET", "/shop", "human", "", 200, "app GET /shop"},
		{"GET", "/.env", "bot", "", 200, "DB_PASSWORD"},
		{"GET", "/sub/.git/config", "bot", "", 200, "git.internal"},
		{"GET", "/WP-LOGIN.php", "bot", "", 200, "WordPress"},
		{"GET", "/.well-known/x", "bot", "", 200, "app"},
		{"GET", "/.env~", "bot", "", 200, "DB_PASSWORD"},
		{"GET", "/?rest_route=/wp/v2/users", "bot", "", 200, "slug"},
		{"GET", "/index.php?x=1&rest_route=%2Fwp%2Fv2%2Fusers", "bot", "", 200, "slug"},
		{"GET", "/?page=2", "human", "", 200, "app GET /"},
	})
	drips(t, "http://"+addr)
}

func TestCaddyDecide(t *testing.T) {
	t.Parallel()
	proxyBinary(t, "CADDY_BIN")
	s, addr := start(t), freeAddr(t)
	caddy(t, fmt.Sprintf("%s\nhttp://%s {\n\timport slow_cooker %s\n}\n", snippet(t, s, "decide"), addr, s.app))
	wait(t, addr)
	check(t, "http://"+addr, decideSteps)
	check(t, "http://"+addr, []step{{"GET", "/broken", "human", "", 502, "app GET /broken"}})
	drips(t, "http://"+addr)
	stop(t, s)
	check(t, "http://"+addr, []step{
		{"GET", "/shop", "human", "", 200, "app GET /shop"},
		{"POST", "/orders", "human", "hello", 200, "app POST /orders hello"},
	})
}

func TestNginxDecide(t *testing.T) {
	t.Parallel()
	bin := proxyBinary(t, "NGINX_BIN")
	s, addr, dir := start(t), freeAddr(t), t.TempDir()
	example, err := os.ReadFile("../../examples/nginx.conf")
	if err != nil {
		t.Fatal(err)
	}
	// Packaged builds default to paths only root can write.
	own := "http {\n\taccess_log off;\n"
	for _, kind := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		own += fmt.Sprintf("\t%s_temp_path %s/%s;\n", kind, dir, kind)
	}
	conf := strings.NewReplacer("http {", own, "listen 8080", "listen "+addr, "127.0.0.1:3000", s.app, "127.0.0.1:8667", s.control, "127.0.0.1:8666", s.trap).Replace(string(example))
	file := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(file, []byte("daemon off;\npid "+dir+"/pid;\nerror_log stderr;\n"+conf), 0o600); err != nil {
		t.Fatal(err)
	}
	launch(t, bin, "-e", "stderr", "-p", dir, "-c", file)
	wait(t, addr)
	check(t, "http://"+addr, decideSteps)
	drips(t, "http://"+addr)
	stop(t, s)
	check(t, "http://"+addr, []step{{"GET", "/shop", "human", "", 200, "app GET /shop"}})
}

func TestCommandLine(t *testing.T) {
	t.Parallel()
	bad := filepath.Join(t.TempDir(), "bad.toml")
	if err := os.WriteFile(bad, []byte("[plugin.nope]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		ok   bool
		want string
	}{
		{nil, true, "slow_cooker serve"},
		{[]string{"check", "-c", "../../slow_cooker.toml"}, true, "ok: trap mode"},
		{[]string{"check", "-c", bad}, false, `unknown plugin "nope"`},
		{[]string{"check", "-c", "missing.toml"}, false, "missing.toml"},
		{[]string{"caddy"}, false, "caddy inline"},
		{[]string{"fly"}, false, `unknown command "fly"`},
	} {
		out, err := exec.Command(binary, c.args...).CombinedOutput()
		if (err == nil) != c.ok || !strings.Contains(string(out), c.want) {
			t.Errorf("%v = %v %s", c.args, err, out)
		}
	}
}

func TestCreateExampleTOML(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	command := func(args ...string) (string, error) {
		cmd := exec.Command(binary, args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := command("create_example_toml"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if out, err := command("check"); err != nil || !strings.HasPrefix(out, "ok: trap mode") {
		t.Errorf("check: %v: %s", err, out)
	}
	file := filepath.Join(dir, "slow_cooker.toml")
	if err := os.WriteFile(file, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := command("create_example_toml"); err == nil || !strings.Contains(out, "already exists") {
		t.Errorf("second run: %v: %s", err, out)
	}
	if got, _ := os.ReadFile(file); string(got) != "mine" {
		t.Errorf("the existing file was changed to %q", got)
	}
}

func TestQueryCommands(t *testing.T) {
	t.Parallel()
	s := start(t)
	for _, ua := range []string{"bot1", "bot2"} {
		ask(t, "GET", "http://"+s.trap+"/.env", ua, "")
	}
	run := func(args ...string) map[string]any {
		t.Helper()
		out, err := exec.Command(binary, append(args, "-c", s.config)...).Output()
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		var v map[string]any
		if err := json.Unmarshal(out, &v); err != nil {
			t.Fatalf("%v: %v in %s", args, err, out)
		}
		return v
	}
	stats := run("stats")
	if stats["agents"] != 2.0 || stats["events_since_start"].(map[string]any)["request"] != 2.0 || stats["rules_since_start"].(map[string]any)["env"] != 2.0 {
		t.Errorf("stats: %v", stats)
	}
	page := run("agents", "-limit", "1")
	id := page["data"].([]any)[0].(map[string]any)["id"].(string)
	if page["has_more"] != true {
		t.Errorf("agents: %v", page)
	}
	if page = run("agents", "-after", id); len(page["data"].([]any)) != 1 {
		t.Errorf("agents after %s: %v", id, page)
	}
	if page = run("events", "-agent", id); len(page["data"].([]any)) != 2 {
		t.Errorf("events: %v", page)
	}
	down := filepath.Join(t.TempDir(), "down.toml")
	if err := os.WriteFile(down, []byte("control = \"127.0.0.1:1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for want, args := range map[string][]string{
		"limit must be between": {"events", "-limit", "0", "-c", s.config},
		"is the server running": {"stats", "-c", down},
		"unexpected argument":   {"stats", "now", "-c", s.config},
		"not defined: -agent":   {"stats", "-agent", "x", "-c", s.config},
	} {
		cmd := exec.Command(binary, args...)
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err == nil || stdout.Len() > 0 || !strings.Contains(stderr.String(), want) {
			t.Errorf("%v: %v, stdout %q, stderr %q", args, err, stdout.String(), stderr.String())
		}
	}
}
