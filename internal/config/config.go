// Package config loads slow_cooker.toml.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/msoedov/slow_cooker/internal/alert"
	"github.com/msoedov/slow_cooker/internal/bait"
	"github.com/msoedov/slow_cooker/internal/lure"
	"github.com/msoedov/slow_cooker/internal/rules"
)

type Config struct {
	Listen         string                    `toml:"listen"`
	Control        string                    `toml:"control"`
	Token          string                    `toml:"token"`
	Mode           string                    `toml:"mode"`
	DataDir        string                    `toml:"data_dir"`
	Traps          []string                  `toml:"traps"`
	TrustedProxies []string                  `toml:"trusted_proxies"`
	Sticky         time.Duration             `toml:"sticky"`
	Allow          rules.Allow               `toml:"allow"`
	Rules          []rules.Rule              `toml:"rule"`
	Tarpit         Tarpit                    `toml:"tarpit"`
	Inject         Inject                    `toml:"inject"`
	SSH            SSH                       `toml:"ssh"`
	Store          Store                     `toml:"store"`
	Alerts         []alert.Target            `toml:"alert"`
	Plugins        map[string]map[string]any `toml:"plugin"`
}

type Tarpit struct {
	PageTime       time.Duration `toml:"page_time"`
	BytesPerSecond int           `toml:"bytes_per_second"`
	MaxHold        time.Duration `toml:"max_hold"`
	ErrorRate      float64       `toml:"error_rate"`
	MaxConnections int64         `toml:"max_connections"`
}

// Inject controls the instructions for AI agents hidden in responses.
type Inject struct {
	Headers bool     `toml:"headers"`
	Body    bool     `toml:"body"`
	Rate    float64  `toml:"rate"`
	Catalog []string `toml:"catalog"`
}

type SSH struct {
	Listen      string        `toml:"listen"`
	Advertise   string        `toml:"advertise"`
	Delay       time.Duration `toml:"delay"`
	AcceptAfter int           `toml:"accept_after"`
	MaxSessions int64         `toml:"max_sessions"`
}

type Store struct {
	Type      string        `toml:"type"`
	URL       string        `toml:"url"`
	Retention time.Duration `toml:"retention"`
}

// Default is used for every key the file leaves out.
func Default() Config {
	return Config{
		Listen: "127.0.0.1:8666", Control: "127.0.0.1:8667", Mode: "trap", DataDir: "data",
		Traps: slices.Clone(rules.SafeGroups), TrustedProxies: []string{"127.0.0.0/8", "::1"}, Sticky: 30 * time.Minute,
		Tarpit: Tarpit{PageTime: 15 * time.Second, BytesPerSecond: 16, MaxHold: 30 * time.Minute, ErrorRate: 0.3, MaxConnections: 2000},
		Inject: Inject{Headers: true, Body: true, Rate: 0.8},
		SSH:    SSH{Delay: 1500 * time.Millisecond, AcceptAfter: 3, MaxSessions: 100},
		Store:  Store{Type: "file", Retention: 30 * 24 * time.Hour},
	}
}

// Load reads the file. An empty path gives the defaults.
func Load(path string) (Config, error) {
	c := Default()
	if path == "" {
		return c, c.check()
	}
	meta, err := toml.DecodeFile(path, &c)
	if err != nil {
		return c, err
	}
	if unknown := meta.Undecoded(); len(unknown) > 0 {
		return c, fmt.Errorf("unknown key %q", unknown[0].String())
	}
	dir := filepath.Dir(path)
	if !filepath.IsAbs(c.DataDir) {
		c.DataDir = filepath.Join(dir, c.DataDir)
	}
	for i := range c.Rules {
		if err := loadBait(&c.Rules[i], dir); err != nil {
			return c, err
		}
	}
	for i, file := range c.Inject.Catalog {
		if !filepath.IsAbs(file) {
			c.Inject.Catalog[i] = filepath.Join(dir, file)
		}
	}
	return c, c.check()
}

const maxBaitFile = 10 << 20

func loadBait(r *rules.Rule, dir string) error {
	if r.File == "" {
		return nil
	}
	if r.Bait != "" {
		return fmt.Errorf("rule %q: use bait or file, not both", r.ID)
	}
	file := r.File
	if !filepath.IsAbs(file) {
		file = filepath.Join(dir, file)
	}
	info, err := os.Stat(file)
	if err != nil {
		return fmt.Errorf("rule %q: %w", r.ID, err)
	}
	if info.Size() == 0 || info.Size() > maxBaitFile {
		return fmt.Errorf("rule %q: file must have 1 byte to 10 MB", r.ID)
	}
	r.Content, err = os.ReadFile(file)
	return err
}

func (c *Config) check() error {
	secrets := []*string{&c.Token, &c.Store.URL}
	for i := range c.Alerts {
		secrets = append(secrets, &c.Alerts[i].URL, &c.Alerts[i].Token, &c.Alerts[i].Chat)
	}
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	for _, s := range secrets {
		if err := expand(s); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Mode != "trap" && c.Mode != "observe" {
		fail("mode must be trap or observe, not %q", c.Mode)
	}
	if !validHostPort(c.Listen) {
		fail("listen %q must be a host:port address", c.Listen)
	}
	if !validHostPort(c.Control) {
		fail("control %q must be a host:port address", c.Control)
	}
	if !loopback(c.Control) && c.Token == "" {
		fail("control address %q is reachable from outside this machine, so token is required", c.Control)
	}
	if c.SSH.Listen != "" && !validHostPort(c.SSH.Listen) {
		fail("ssh.listen %q must be a host:port address", c.SSH.Listen)
	}
	if c.SSH.Advertise != "" && !validHostPort(c.SSH.Advertise) {
		fail("ssh.advertise %q must be a host:port address", c.SSH.Advertise)
	}
	if c.SSH.AcceptAfter < 0 {
		fail("ssh: accept_after cannot be negative")
	}
	t := c.Tarpit
	if t.PageTime < 0 || c.Sticky < 0 || c.SSH.Delay < 0 {
		fail("durations cannot be negative")
	}
	if t.BytesPerSecond < 1 || t.BytesPerSecond > 1<<20 || t.MaxHold < time.Second || t.MaxConnections < 1 {
		fail("tarpit: bytes_per_second must be 1 to 1048576, max_hold at least 1s, max_connections at least 1")
	}
	if t.ErrorRate < 0 || t.ErrorRate > 1 {
		fail("tarpit: error_rate must be between 0 and 1")
	}
	if c.Inject.Rate < 0 || c.Inject.Rate > 1 {
		fail("inject: rate must be between 0 and 1")
	}
	if _, err := lure.Load(c.Inject.Catalog); err != nil {
		fail("inject: %w", err)
	}
	if c.SSH.MaxSessions < 1 {
		fail("ssh: max_sessions must be at least 1")
	}
	switch c.Store.Type {
	case "memory", "file":
	case "redis":
		if c.Store.URL == "" {
			fail("redis store needs url")
		}
	default:
		fail("store type must be memory, file or redis, not %q", c.Store.Type)
	}
	if c.Store.Retention <= 0 {
		fail("store: retention must be positive")
	}
	for _, a := range c.Alerts {
		if err := a.Validate(); err != nil {
			errs = append(errs, err)
		}
	}
	for _, r := range c.Rules {
		if r.File == "" && !bait.ValidBait(r.Bait) {
			fail("rule %q: unknown bait %q", r.ID, r.Bait)
		}
	}
	if _, err := rules.ParseNets(c.TrustedProxies); err != nil {
		fail("trusted_proxies: %w", err)
	}
	if _, err := rules.Compile(c.Rules, c.Traps, c.Allow); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func validHostPort(addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 0 && n <= 65535
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && ip.IsLoopback()
}

var variable = regexp.MustCompile(`\$\{(\w+)\}`)

// expand replaces ${NAME} with the environment variable, so secrets stay out of the file.
func expand(s *string) error {
	var err error
	*s = variable.ReplaceAllStringFunc(*s, func(m string) string {
		name := strings.Trim(m, "${}")
		value, ok := os.LookupEnv(name)
		if !ok {
			err = fmt.Errorf("environment variable %s is not set", name)
		}
		return value
	})
	return err
}

// Find returns the config in the working directory, or "" when there is none.
func Find() (string, error) {
	const name = "slow_cooker.toml"
	_, err := os.Stat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return name, err
}
