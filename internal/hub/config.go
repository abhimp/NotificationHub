package hub

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds runtime settings. Values come from an optional env-style
// config file (KEY=VALUE per line) and are overridden by real environment
// variables.
type Config struct {
	Listen       string        // address to bind, e.g. 127.0.0.1:8080
	SenderAuth   string        // "key" (bearer sender key) or "none"
	ReceiverAuth string        // "mtls", "cloudflare", "token" or "none"
	ProxySecret  string        // header value nginx sends; required for mtls and cloudflare
	EdgeSecret   string        // header value Cloudflare sends; required for cloudflare
	CertValidity time.Duration // lifetime of issued client certificates
	DataDir      string        // where state.json and admin-key.txt live
	AdminKey     string        // optional admin key supplied from a secret
	AutoPair     bool          // issue device tokens without approval
	PairTTL      time.Duration // pairing-code lifetime
	TokenTTL     time.Duration // registration-token lifetime
	HistoryMax   int           // inbox size
	VAPIDSubject string        // contact included in VAPID signatures
	TrustProxy   bool          // take client IP from X-Real-IP / X-Forwarded-For
	MaxPending   int           // cap on pending pairing requests

	// Rate limits, per minute. Per-IP limits use the client IP from nginx.
	NotifyPerIP  int // POST /api/notify per IP
	NotifyGlobal int // notifications delivered per minute across all senders
	APIPerIP     int // admin API (app) requests per IP
}

// LoadConfig reads the config file (if path is non-empty) and applies
// environment overrides.
func LoadConfig(path string) (*Config, error) {
	vals := map[string]string{}
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open config: %w", err)
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		ln := 0
		for sc.Scan() {
			ln++
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				return nil, fmt.Errorf("config %s:%d: expected KEY=VALUE", path, ln)
			}
			v = strings.TrimSpace(v)
			if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
				v = v[1 : len(v)-1]
			}
			vals[strings.TrimSpace(k)] = v
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	lookup := func(k string) (string, bool) {
		if v, ok := os.LookupEnv(k); ok {
			return v, true
		}
		v, ok := vals[k]
		return v, ok
	}
	get := func(k, def string) string {
		if v, ok := lookup(k); ok {
			return v
		}
		return def
	}

	c := &Config{
		Listen:       get("LISTEN", "127.0.0.1:8080"),
		DataDir:      get("DATA_DIR", "./data"),
		AdminKey:     get("ADMIN_KEY", ""),
		VAPIDSubject: get("VAPID_SUBJECT", "mailto:admin@localhost"),
	}
	var err error
	if _, ok := lookup("AUTH"); ok {
		return nil, fmt.Errorf("AUTH was replaced by SENDER_AUTH and RECEIVER_AUTH; update the config")
	}
	c.SenderAuth = strings.ToLower(get("SENDER_AUTH", "key"))
	if c.SenderAuth != "key" && c.SenderAuth != "none" {
		return nil, fmt.Errorf("SENDER_AUTH: must be key or none")
	}
	c.ReceiverAuth = strings.ToLower(get("RECEIVER_AUTH", "mtls"))
	switch c.ReceiverAuth {
	case "mtls", "cloudflare", "token", "none":
	default:
		return nil, fmt.Errorf("RECEIVER_AUTH: must be mtls, cloudflare, token or none")
	}
	c.ProxySecret = get("PROXY_SECRET", "")
	if (c.ReceiverAuth == "mtls" || c.ReceiverAuth == "cloudflare") && len(c.ProxySecret) < 16 {
		return nil, fmt.Errorf("PROXY_SECRET: RECEIVER_AUTH=%s needs a secret of at least 16 characters, shared with nginx", c.ReceiverAuth)
	}
	c.EdgeSecret = get("CF_EDGE_SECRET", "")
	if c.ReceiverAuth == "cloudflare" && len(c.EdgeSecret) < 16 {
		return nil, fmt.Errorf("CF_EDGE_SECRET: RECEIVER_AUTH=cloudflare needs a secret of at least 16 characters, set by a Cloudflare transform rule")
	}
	if c.AutoPair, err = parseBool(get("AUTO_PAIR", "false")); err != nil {
		return nil, fmt.Errorf("AUTO_PAIR: %w", err)
	}
	if c.TrustProxy, err = parseBool(get("TRUST_PROXY", "true")); err != nil {
		return nil, fmt.Errorf("TRUST_PROXY: %w", err)
	}
	ints := []struct {
		key string
		def int
		dst *int
	}{
		{"HISTORY_MAX", 500, &c.HistoryMax},
		{"MAX_PENDING_PAIRS", 20, &c.MaxPending},
		{"NOTIFY_RATE_PER_IP", 60, &c.NotifyPerIP},
		{"NOTIFY_RATE_GLOBAL", 120, &c.NotifyGlobal},
		{"API_RATE_PER_IP", 300, &c.APIPerIP},
	}
	for _, it := range ints {
		n, err := strconv.Atoi(get(it.key, strconv.Itoa(it.def)))
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("%s: must be a positive integer", it.key)
		}
		*it.dst = n
	}
	durs := []struct {
		key string
		def int
		dst *time.Duration
	}{
		{"CERT_DAYS", 730, &c.CertValidity},
		{"PAIR_TTL_MINUTES", 10, &c.PairTTL},
		{"TOKEN_TTL_MINUTES", 15, &c.TokenTTL},
	}
	for _, it := range durs {
		n, err := strconv.Atoi(get(it.key, strconv.Itoa(it.def)))
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("%s: must be a positive integer", it.key)
		}
		unit := time.Minute
		if strings.HasSuffix(it.key, "_DAYS") {
			unit = 24 * time.Hour
		}
		*it.dst = time.Duration(n) * unit
	}
	return c, nil
}

func parseBool(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off", "":
		return false, nil
	}
	return false, fmt.Errorf("invalid boolean %q", s)
}
