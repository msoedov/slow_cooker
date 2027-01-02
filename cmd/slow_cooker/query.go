package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/msoedov/slow_cooker/internal/config"
)

// query registers the flags of a read command and returns the command,
// which prints the JSON answer of the running server.
func query(name string, flags *flag.FlagSet) func(config.Config) error {
	path, params := "/api/v1/"+name, url.Values{}
	param := func(flagName, key, help string) {
		flags.Func(flagName, help, func(v string) error { params.Set(key, v); return nil })
	}
	if name != "stats" && name != "ips" {
		param("limit", "limit", "how many to return, 1 to 100 (default 20)")
		param("after", "starting_after", "continue after this id")
	}
	if name == "ips" {
		param("limit", "limit", "how many to return, 1 to 100 (default 20)")
		param("after", "starting_after", "continue after this IP")
	}
	if name == "events" {
		param("agent", "agent", "only events of this agent id")
		param("since", "since", "only events at or after this RFC3339 time")
		param("until", "until", "only events at or before this RFC3339 time")
	}
	return func(c config.Config) error {
		host, port, err := net.SplitHostPort(c.Control)
		if err != nil {
			return err
		}
		if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
			host = "127.0.0.1"
		}
		target := url.URL{Scheme: "http", Host: net.JoinHostPort(host, port), Path: path, RawQuery: params.Encode()}
		return fetch(target.String(), c.Token)
	}
}

func fetch(target, token string) error {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("is the server running? %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		_, err = io.Copy(os.Stdout, resp.Body)
		return err
	}
	var problem struct{ Error struct{ Message string } }
	if json.NewDecoder(resp.Body).Decode(&problem) != nil || problem.Error.Message == "" {
		return errors.New("server answered " + strconv.Itoa(resp.StatusCode))
	}
	return errors.New(problem.Error.Message)
}
