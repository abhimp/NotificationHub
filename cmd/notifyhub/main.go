// Command notifyhub runs the Notify Hub server and the admin CLI.
package main

import (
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
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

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
  serve                       run the server (default)
  version                     print the version
  healthcheck                 exit 0 if the local server answers /api/health

Admin (talk to the running server with the admin key; run as root or the service user):
  cert issue NAME [-out FILE] issue a client certificate (.p12) for a device (RECEIVER_AUTH=mtls)
  device add NAME -cert FILE  register a device by its certificate PEM (e.g. issued by Cloudflare)
  devices                     list devices
  device revoke ID            revoke a device (its certificate or token stops working)
  sender add NAME URL         create a one-time sender registration token
  approve CODE [NAME]         approve a pairing code (RECEIVER_AUTH=token)
  reset-admin                 rotate the admin key (devices keep working)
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
	case "cert":
		err = certCmd(cfg, args)
	case "devices":
		err = listDevices(cfg)
	case "device":
		switch {
		case len(args) >= 1 && args[0] == "add":
			err = deviceAdd(cfg, args[1:])
		case len(args) == 2 && args[0] == "revoke":
			err = adminCall(cfg, "POST", "/api/admin/devices/"+args[1]+"/revoke", nil, nil)
			if err == nil {
				fmt.Println("revoked", args[1])
			}
		default:
			err = errors.New("usage: notifyhub device add NAME -cert FILE | notifyhub device revoke ID")
		}
	case "sender":
		err = senderCmd(cfg, args)
	case "approve":
		if len(args) < 1 {
			err = errors.New("usage: notifyhub approve CODE [NAME]")
			break
		}
		var out map[string]any
		err = adminCall(cfg, "POST", "/api/admin/pair/approve", map[string]string{"code": args[0], "name": strings.Join(args[1:], " ")}, &out)
		if err == nil {
			fmt.Printf("approved %v (%v)\n", out["name"], out["deviceId"])
		}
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
	log.Printf("notifyhub %s listening on %s (sender auth %s, receiver auth %s, trust-proxy %v)",
		version, cfg.Listen, cfg.SenderAuth, cfg.ReceiverAuth, cfg.TrustProxy)
	if cfg.SenderAuth == "none" {
		log.Printf("WARNING: SENDER_AUTH=none: anyone who can reach the hub can send notifications")
	}
	if cfg.ReceiverAuth == "none" {
		log.Printf("WARNING: RECEIVER_AUTH=none: anyone who can reach the hub can manage it")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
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
	key, err := hub.ResetAdminKey(cfg.DataDir)
	if err != nil {
		return err
	}
	// When run as root, hand the files to the data dir's owner (the service user).
	if os.Geteuid() == 0 {
		if st, err := os.Stat(cfg.DataDir); err == nil {
			if sys, ok := st.Sys().(*syscall.Stat_t); ok {
				for _, f := range []string{"admin-key.txt", "admin-key.sha256"} {
					os.Chown(filepath.Join(cfg.DataDir, f), int(sys.Uid), int(sys.Gid))
				}
			}
		}
	}
	fmt.Printf("New admin key written to %s\n%s\n", filepath.Join(cfg.DataDir, "admin-key.txt"), key)
	return nil
}

// adminCall calls the local server's admin API with the admin key.
func adminCall(cfg *hub.Config, method, path string, in, out any) error {
	key := cfg.AdminKey
	if key == "" {
		b, err := os.ReadFile(filepath.Join(cfg.DataDir, "admin-key.txt"))
		if err != nil {
			return fmt.Errorf("read admin key (run as root or the service user): %w", err)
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
			return fmt.Errorf("%s: %s", resp.Status, e.Error)
		}
		return fmt.Errorf("%s", resp.Status)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

var unsafeFileChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func certCmd(cfg *hub.Config, args []string) error {
	if len(args) == 0 || args[0] != "issue" {
		return errors.New("usage: notifyhub cert issue NAME [-out FILE]")
	}
	fs := flag.NewFlagSet("cert issue", flag.ContinueOnError)
	outPath := fs.String("out", "", "where to write the .p12 (default ./<NAME>.p12)")
	name, err := parseNameAndFlags(fs, args[1:])
	if err != nil {
		return err
	}
	if name == "" {
		return errors.New("usage: notifyhub cert issue NAME [-out FILE]")
	}
	if *outPath == "" {
		*outPath = strings.Trim(unsafeFileChars.ReplaceAllString(name, "-"), "-") + ".p12"
	}
	if _, err := os.Stat(*outPath); err == nil {
		return fmt.Errorf("%s already exists", *outPath)
	}
	var out struct {
		DeviceID    string    `json:"deviceId"`
		Name        string    `json:"name"`
		Fingerprint string    `json:"fingerprint"`
		NotAfter    time.Time `json:"notAfter"`
		Password    string    `json:"password"`
		P12         []byte    `json:"p12"`
	}
	if err := adminCall(cfg, "POST", "/api/admin/certs", map[string]string{"name": name}, &out); err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, out.P12, 0o600); err != nil {
		return err
	}
	fmt.Printf(`Issued a client certificate for %q (device %s)
  File:        %s
  Password:    %s
  Expires:     %s
  Fingerprint: %s

Copy the file to the device (AirDrop, email to yourself, USB) and install it:
  iPhone/iPad: open the file, then Settings > Profile Downloaded > Install.
  Android:     Settings > Security > Encryption & credentials > Install a certificate > VPN & app user certificate.
  Desktop:     import it into the OS/browser certificate store.
Then delete the file; the password is not stored anywhere.
`, out.Name, out.DeviceID, *outPath, out.Password, out.NotAfter.Format("2006-01-02"), out.Fingerprint)
	return nil
}

// parseNameAndFlags parses flags that may come before or after the
// (possibly multi-word) name.
func parseNameAndFlags(fs *flag.FlagSet, args []string) (string, error) {
	var names []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return "", err
		}
		if fs.NArg() == 0 {
			break
		}
		names = append(names, fs.Arg(0))
		args = fs.Args()[1:]
	}
	return strings.Join(names, " "), nil
}

func deviceAdd(cfg *hub.Config, args []string) error {
	fs := flag.NewFlagSet("device add", flag.ContinueOnError)
	certPath := fs.String("cert", "", "PEM file with the device's client certificate (public part only)")
	name, err := parseNameAndFlags(fs, args)
	if err != nil {
		return err
	}
	if name == "" || *certPath == "" {
		return errors.New("usage: notifyhub device add NAME -cert FILE")
	}
	pemText, err := os.ReadFile(*certPath)
	if err != nil {
		return err
	}
	if bytes.Contains(pemText, []byte("PRIVATE KEY")) {
		return fmt.Errorf("%s contains a private key; pass a file with only the certificate", *certPath)
	}
	var out struct {
		DeviceID string    `json:"deviceId"`
		Name     string    `json:"name"`
		SHA256   string    `json:"sha256"`
		NotAfter time.Time `json:"notAfter"`
	}
	if err := adminCall(cfg, "POST", "/api/admin/devices", map[string]string{"name": name, "cert": string(pemText)}, &out); err != nil {
		return err
	}
	fmt.Printf("Added device %q (%s)\n  SHA-256:  %s\n  Expires:  %s\n", out.Name, out.DeviceID, out.SHA256, out.NotAfter.Format("2006-01-02"))
	return nil
}

func listDevices(cfg *hub.Config) error {
	var out struct {
		Devices []struct {
			ID            string    `json:"id"`
			Name          string    `json:"name"`
			Revoked       bool      `json:"revoked"`
			Subscriptions int       `json:"subscriptions"`
			LastSeen      time.Time `json:"lastSeen"`
			CertNotAfter  time.Time `json:"certNotAfter"`
		} `json:"devices"`
	}
	if err := adminCall(cfg, "GET", "/api/admin/devices", nil, &out); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSTATE\tSUBS\tLAST SEEN\tCERT EXPIRES")
	day := func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return t.Local().Format("2006-01-02")
	}
	for _, d := range out.Devices {
		state := "active"
		if d.Revoked {
			state = "revoked"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n", d.ID, d.Name, state, d.Subscriptions, day(d.LastSeen), day(d.CertNotAfter))
	}
	return tw.Flush()
}

func senderCmd(cfg *hub.Config, args []string) error {
	if len(args) != 3 || args[0] != "add" {
		return errors.New("usage: notifyhub sender add NAME URL")
	}
	var out struct {
		Token     string    `json:"token"`
		Name      string    `json:"name"`
		URL       string    `json:"url"`
		ExpiresAt time.Time `json:"expiresAt"`
	}
	if err := adminCall(cfg, "POST", "/api/admin/senders", map[string]string{"name": args[1], "url": args[2]}, &out); err != nil {
		return err
	}
	fmt.Printf(`One-time registration token for %q (expires %s):
  %s

The service exchanges it for its sender key (shown once):
  curl -X POST https://<hub>/api/register -H 'content-type: application/json' -d '{"token":"%s"}'
`, out.Name, out.ExpiresAt.Local().Format("15:04"), out.Token, out.Token)
	return nil
}
