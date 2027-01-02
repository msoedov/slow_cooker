package unit

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/msoedov/slow_cooker/internal/config"
)

func write(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "slow_cooker.toml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigErrors(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		`mod = "trap"`:                      `unknown key "mod"`,
		`mode = "block"`:                    "mode must be trap or observe",
		`control = ":8667"`:                 "token is required",
		`token = "${NOT_SET_ANYWHERE}"`:     "NOT_SET_ANYWHERE is not set",
		"[tarpit]\nbytes_per_second = 0":    "bytes_per_second",
		"[tarpit]\nerror_rate = 2.0":        "error_rate",
		"[inject]\nrate = 1.5":              "inject: rate",
		"[inject]\ncatalog = [\"no.csv\"]":  "no.csv",
		"[store]\ntype = \"sql\"":           "store type",
		"[store]\ntype = \"redis\"":         "redis store needs url",
		`listen = "nope"`:                   "listen",
		`control = "127.0.0.1:99999"`:       "control",
		"[ssh]\nlisten = \"nope\"":          "ssh.listen",
		"[ssh]\nadvertise = \"host\"":       "ssh.advertise",
		"[ssh]\naccept_after = -1":          "accept_after",
		"[[alert]]\ntype = \"slack\"":       "slack alert needs url",
		"[[alert]]\ntype = \"discord\"":     "discord alert needs url",
		"[[alert]]\ntype = \"fax\"":         "unknown alert type",
		"[[rule]]\nid=\"a\"\npath=[\"/a\"]": "unknown bait",
		"[store]\nretention = \"0s\"":       "retention must be positive",
		`trusted_proxies = ["x"]`:           "trusted_proxies",
	} {
		if _, err := config.Load(write(t, text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", text, err, want)
		}
	}
	// The message for a missing file is OS-specific; check the wrapped error instead.
	if _, err := config.Load(write(t, "[[rule]]\nid=\"a\"\npath=[\"/a\"]\nfile=\"no\"")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing rule file: got %v, want fs.ErrNotExist", err)
	}
}

func TestConfigEnvironment(t *testing.T) {
	t.Setenv("COOKER_TEST_TOKEN", "s3cret")
	c, err := config.Load(write(t, "control = \":1\"\ntoken = \"${COOKER_TEST_TOKEN}\"\nsticky = \"5m\""))
	if err != nil || c.Token != "s3cret" || c.Sticky.Minutes() != 5 || c.Tarpit.BytesPerSecond != 16 || c.Store.Retention != 30*24*time.Hour {
		t.Fatalf("got %+v, %v", c, err)
	}
}

func TestSampleConfig(t *testing.T) {
	t.Parallel()
	if _, err := config.Load("../../slow_cooker.toml"); err != nil {
		t.Fatal(err)
	}
}
