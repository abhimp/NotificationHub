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
// variables. Unknown keys are ignored.
type Config struct {
	Listen       string        // address to bind
	DataDir      string        // where state.json and admin-key.txt live
	AdminKey     string        // optional admin key (local CLI) supplied from a secret
	TokenTTL     time.Duration // sender registration-token lifetime
	HistoryMax   int           // inbox size per user
	VAPIDSubject string        // contact included in VAPID signatures
	TrustProxy   bool          // take client IP from X-Real-IP / X-Forwarded-For

	// Rate limits, per minute.
	NotifyPerIP  int // POST /api/notify per IP
	NotifyGlobal int // notifications delivered per minute, all senders combined
	APIPerIP     int // app API requests per IP
	LoginPerIP   int // login attempts per IP (and per username)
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
	get := func(k, def string) string {
		if v, ok := os.LookupEnv(k); ok {
			return v
		}
		if v, ok := vals[k]; ok {
			return v
		}
		return def
	}

	c := &Config{
		Listen:       get("LISTEN", "127.0.0.1:7865"),
		DataDir:      get("DATA_DIR", "./data"),
		AdminKey:     get("ADMIN_KEY", ""),
		VAPIDSubject: get("VAPID_SUBJECT", "mailto:admin@localhost"),
	}
	var err error
	if c.TrustProxy, err = parseBool(get("TRUST_PROXY", "true")); err != nil {
		return nil, fmt.Errorf("TRUST_PROXY: %w", err)
	}
	ints := []struct {
		key string
		def int
		dst *int
	}{
		{"HISTORY_MAX", 500, &c.HistoryMax},
		{"NOTIFY_RATE_PER_IP", 60, &c.NotifyPerIP},
		{"NOTIFY_RATE_GLOBAL", 120, &c.NotifyGlobal},
		{"API_RATE_PER_IP", 300, &c.APIPerIP},
		{"LOGIN_RATE_PER_IP", 10, &c.LoginPerIP},
	}
	for _, it := range ints {
		n, err := strconv.Atoi(get(it.key, strconv.Itoa(it.def)))
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("%s: must be a positive integer", it.key)
		}
		*it.dst = n
	}
	n, err := strconv.Atoi(get("TOKEN_TTL_MINUTES", "15"))
	if err != nil || n <= 0 {
		return nil, fmt.Errorf("TOKEN_TTL_MINUTES: must be a positive integer")
	}
	c.TokenTTL = time.Duration(n) * time.Minute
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
