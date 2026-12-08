// Command notifyhub runs the Notify Hub server and the admin CLI.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"notifyhub/internal/hub"
	"notifyhub/web"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// defaultConfig is used when neither -config nor NOTIFYHUB_CONFIG is given
// and the file exists (the installer's location).
const defaultConfig = "/opt/notifyhub/config/notifyhub.env"

const usage = `Usage: notifyhub [-config FILE] <command> [args]

Server:
  serve                          run the server (default)
  version                        print the version
  healthcheck                    exit 0 if the local server answers /api/health

Users (talk to the running server with the local admin key; run as root):
  users                          list users
  user add NAME [--admin]        create a user (asks for the password)
  user passwd NAME               set a user's password (logs out their devices)
  user role NAME user|admin      change a user's role (at least one admin is kept)
  user del NAME                  delete a user and all their data
  sender add USER NAME           one-time registration token for a sender of USER
  reset-admin                    rotate the local admin key

Passwords are read from the terminal, or from stdin when it isn't one.
`

func main() {
	log.SetFlags(0) // journald adds timestamps
	cfgPath := flag.String("config", os.Getenv("NOTIFYHUB_CONFIG"), "path to KEY=VALUE config file")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage, "\nFlags:\n"); flag.PrintDefaults() }
	flag.Parse()
	if *showVersion || flag.Arg(0) == "version" {
		fmt.Println(version)
		return
	}
	if *cfgPath == "" {
		if _, err := os.Stat(defaultConfig); err == nil {
			*cfgPath = defaultConfig
		}
	}
	cfg, err := hub.LoadConfig(*cfgPath)
	if err != nil {
		fatal(err)
	}
	args := flag.Args()
	cmd := ""
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "", "serve":
		err = serve(cfg)
	case "healthcheck":
		err = healthcheck(cfg)
	case "reset-admin":
		err = resetAdmin(cfg)
	case "users":
		err = listUsers(cfg)
	case "user":
		err = userCmd(cfg, args)
	case "sender":
		err = senderCmd(cfg, args)
	default:
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "notifyhub:", err)
	os.Exit(1)
}

func serve(cfg *hub.Config) error {
	srv, err := hub.New(cfg, web.Static(), version)
	if err != nil {
		return err
	}
	hs := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	log.Printf("notifyhub %s listening on %s", version, cfg.Listen)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go srv.RunSweeper(ctx) // archives expired notifications, deletes old archived ones
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Printf("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return hs.Shutdown(sctx)
}

// localBase turns the listen address into a URL usable from this host.
func localBase(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "http://" + listen
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func healthcheck(cfg *hub.Config) error {
	c := &http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get(localBase(cfg.Listen) + "/api/health")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health: %s", resp.Status)
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}

func resetAdmin(cfg *hub.Config) error {
	if cfg.AdminKey != "" {
		return errors.New("ADMIN_KEY is set in the config; change it there instead")
	}
	if _, err := hub.ResetAdminKey(cfg.DataDir); err != nil {
		return err
	}
	fmt.Println("New local admin key written to", filepath.Join(cfg.DataDir, "admin-key.txt"))
	return nil
}

// adminCall calls the local server's API with the local admin key.
func adminCall(cfg *hub.Config, method, path string, in, out any) error {
	key := cfg.AdminKey
	if key == "" {
		b, err := os.ReadFile(filepath.Join(cfg.DataDir, "admin-key.txt"))
		if err != nil {
			return fmt.Errorf("read admin key (run as root): %w", err)
		}
		key = strings.TrimSpace(string(b))
	}
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, localBase(cfg.Listen)+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("is the server running? %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("%s", resp.Status)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// readPassword asks twice on a terminal, or reads one line from stdin.
func readPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return "", errors.New("no password on stdin")
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	fmt.Fprint(os.Stderr, "Password: ")
	p1, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	fmt.Fprint(os.Stderr, "Repeat password: ")
	p2, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(p1) != string(p2) {
		return "", errors.New("passwords don't match")
	}
	return string(p1), nil
}

func userCmd(cfg *hub.Config, args []string) error {
	if len(args) < 2 {
		return errors.New("usage: notifyhub user add NAME [--admin] | user passwd NAME | user role NAME user|admin | user del NAME")
	}
	sub, name := args[0], args[1]
	switch sub {
	case "add":
		role := "user"
		for _, a := range args[2:] {
			if a == "--admin" || a == "-admin" {
				role = "admin"
			} else {
				return fmt.Errorf("unknown option %s", a)
			}
		}
		pw, err := readPassword()
		if err != nil {
			return err
		}
		if err := adminCall(cfg, "POST", "/api/users", map[string]string{"username": name, "password": pw, "role": role}, nil); err != nil {
			return err
		}
		fmt.Printf("created %s (%s)\n", strings.ToLower(name), role)
	case "passwd":
		pw, err := readPassword()
		if err != nil {
			return err
		}
		if err := adminCall(cfg, "POST", "/api/users/"+url.PathEscape(name)+"/password", map[string]string{"password": pw}, nil); err != nil {
			return err
		}
		fmt.Printf("password changed for %s; their devices were logged out\n", name)
	case "role":
		if len(args) != 3 {
			return errors.New("usage: notifyhub user role NAME user|admin")
		}
		if err := adminCall(cfg, "POST", "/api/users/"+url.PathEscape(name)+"/role", map[string]string{"role": args[2]}, nil); err != nil {
			return err
		}
		fmt.Printf("%s is now %s\n", name, args[2])
	case "del":
		if err := adminCall(cfg, "DELETE", "/api/users/"+url.PathEscape(name), nil, nil); err != nil {
			return err
		}
		fmt.Printf("deleted %s\n", name)
	default:
		return fmt.Errorf("unknown user command %q", sub)
	}
	return nil
}

func listUsers(cfg *hub.Config) error {
	var out struct {
		Users []struct {
			Name     string `json:"name"`
			Role     string `json:"role"`
			Sessions int    `json:"sessions"`
			Senders  int    `json:"senders"`
		} `json:"users"`
	}
	if err := adminCall(cfg, "GET", "/api/users", nil, &out); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "USER\tROLE\tDEVICES\tSENDERS")
	for _, u := range out.Users {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\n", u.Name, u.Role, u.Sessions, u.Senders)
	}
	return tw.Flush()
}

func senderCmd(cfg *hub.Config, args []string) error {
	if len(args) != 3 || args[0] != "add" {
		return errors.New("usage: notifyhub sender add USER NAME")
	}
	var out struct {
		Token     string    `json:"token"`
		Name      string    `json:"name"`
		ExpiresAt time.Time `json:"expiresAt"`
	}
	path := "/api/senders?user=" + url.QueryEscape(args[1])
	if err := adminCall(cfg, "POST", path, map[string]string{"name": args[2]}, &out); err != nil {
		return err
	}
	fmt.Printf(`One-time registration token for %q (expires %s):
  %s

The service exchanges it for its sender key (shown once):
  curl -X POST https://<hub>/api/register -H 'content-type: application/json' -d '{"token":"%s"}'
`, out.Name, out.ExpiresAt.Local().Format("15:04"), out.Token, out.Token)
	return nil
}
