// Command slow_cooker runs the trap.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	slowcooker "github.com/msoedov/slow_cooker"
	"github.com/msoedov/slow_cooker/internal/config"
	"github.com/msoedov/slow_cooker/internal/rules"
	"github.com/msoedov/slow_cooker/plugins"
)

const usage = `slow_cooker is a trap that wastes the time of attacking agents.

  slow_cooker create_example_toml   write slow_cooker.toml here, never over an existing file

  slow_cooker serve          start the trap
  slow_cooker check          validate the config
  slow_cooker caddy inline   print a Caddy matcher that sends bait paths to the trap
  slow_cooker caddy decide   print a Caddy snippet that asks the trap about every request

  slow_cooker stats          print totals from the running server
  slow_cooker agents         print caught clients, newest first
  slow_cooker ips            print clients grouped by IP address
  slow_cooker events         print what they did, newest first

The last four print JSON. agents, ips and events take -limit and -after,
and events takes -agent <id>, -since and -until (RFC3339 times). They contain
text written by attackers.

The other commands take -c <file>. The default is ./slow_cooker.toml.
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "slow_cooker:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}
	name, args := args[0], args[1:]
	if name == "create_example_toml" {
		if len(args) > 0 {
			return fmt.Errorf("unexpected argument %q", args[0])
		}
		return createExample()
	}
	if name == "caddy" {
		if len(args) == 0 {
			return errors.New("use: slow_cooker caddy inline, or slow_cooker caddy decide")
		}
		name, args = "caddy "+args[0], args[1:]
	}
	commands := map[string]func(config.Config) error{
		"serve": func(c config.Config) error {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return serve(ctx, c)
		},
		"check":        check,
		"caddy inline": caddyInline,
		"caddy decide": caddyDecide,
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	command := commands[name]
	switch name {
	case "stats", "agents", "ips", "events":
		command = query(name, flags)
	}
	if command == nil {
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown command %q", name)
	}
	path := flags.String("c", "", "config file")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if *path == "" {
		found, err := config.Find()
		if err != nil {
			return err
		}
		*path = found
	}
	c, err := config.Load(*path)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	for name := range c.Plugins {
		if !plugins.Known(name) {
			return fmt.Errorf("config: unknown plugin %q", name)
		}
	}
	return command(c)
}

func createExample() error {
	const name = "slow_cooker.toml"
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // it may hold a token
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists, so nothing was changed", name)
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(slowcooker.ExampleTOML); err != nil {
		return errors.Join(err, f.Close())
	}
	fmt.Println("wrote", name)
	return f.Close()
}

func check(c config.Config) error {
	set, err := rules.Compile(c.Rules, c.Traps, c.Allow)
	if err != nil {
		return err
	}
	fmt.Printf("ok: %s mode, %d rules, %d alerts, %s store\n", c.Mode, len(set.Rules()), len(c.Alerts), c.Store.Type)
	return nil
}

func caddyInline(c config.Config) error {
	set, err := rules.Compile(c.Rules, c.Traps, c.Allow)
	if err != nil {
		return err
	}
	allow := ""
	if len(c.Allow.Path) > 0 {
		allow += fmt.Sprintf("\tnot path %s\n", strings.Join(c.Allow.Path, " "))
	}
	if len(c.Allow.IP) > 0 {
		allow += fmt.Sprintf("\tnot client_ip %s\n", strings.Join(c.Allow.IP, " "))
	}
	handle := func(matcher string) string {
		return fmt.Sprintf("handle @%s {\n\treverse_proxy %s {\n\t\tflush_interval -1\n\t}\n}\n", matcher, c.Listen)
	}
	queries := ""
	fmt.Print("@slow_cooker {\n" + allow + "\tpath")
	for i, r := range set.Rules() {
		if len(r.Path) == 0 || len(r.UserAgent) > 0 || len(r.Method) > 0 {
			continue // these need more than a path, so only decide can apply them
		}
		if r.Query != "" { // a matcher of its own, because Caddy joins the lines of one with "and"
			name := fmt.Sprintf("slow_cooker_%d", i)
			queries += fmt.Sprintf("@%s {\n%s\tpath %s\n\tquery %s=*\n}\n%s", name, allow, strings.Join(r.Path, " "), r.Query, handle(name))
			continue
		}
		fmt.Printf(" \\\n\t\t%s", strings.Join(r.Path, " "))
	}
	fmt.Print("\n}\n" + handle("slow_cooker") + queries)
	return nil
}

func caddyDecide(c config.Config) error {
	auth := ""
	if c.Token != "" {
		auth = "\t\t\theader_up X-Cooker-Token " + strconv.Quote(c.Token) + "\n"
	}
	fmt.Printf(`# Put this outside the site block, then add "import slow_cooker <app address>" inside it.
(slow_cooker) {
	route {
		reverse_proxy %s {
			method GET
			rewrite /decide
			header_up X-Forwarded-Method {method}
			header_up X-Forwarded-Uri {uri}
%s			transport http {
				dial_timeout 200ms
				response_header_timeout 500ms
			}
			@trap status 403
			handle_response @trap {
				reverse_proxy %s {
					flush_interval -1
				}
			}
			handle_response {
				vars slow_cooker_asked yes
			}
		}
		reverse_proxy {args[0]}
	}
	# When slow_cooker is down, visitors still reach the app.
	handle_errors 502 504 {
		@not_asked not vars slow_cooker_asked yes
		reverse_proxy @not_asked {args[0]}
	}
}
`, c.Control, auth, c.Listen)
	return nil
}
