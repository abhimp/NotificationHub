package hub

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxBodyRunes   = 500
	maxTitleRunes  = 100
	maxNameRunes   = 60
	maxURLBytes    = 512
	maxSubsPerDev  = 10
	adminDeviceID  = "admin"
	openDeviceID   = "open" // owner of subscriptions made while RECEIVER_AUTH=none
	adminKeyFile   = "admin-key.txt"
	adminHashFile  = "admin-key.sha256"
	requestMaxBody = 16 << 10
)

type pairRequest struct {
	ID        string
	Code      string
	PollHash  string
	Name      string
	UserAgent string
	ExpiresAt time.Time
	DeviceID  string // set once approved
}

// Server is the Notify Hub HTTP server.
type Server struct {
	cfg     *Config
	store   *Store
	pusher  *Pusher
	static  fs.FS
	ca      *clientCA // RECEIVER_AUTH=mtls only
	version string
	now     func() time.Time

	pmu   sync.Mutex
	pairs map[string]*pairRequest

	limRegister   *rateLimiter
	limNotify     *rateLimiter
	limGlobal     *rateLimiter // all notifications, all senders
	limAPI        *rateLimiter
	limPair       *rateLimiter
	limPairStatus *rateLimiter
	limAuthFail   *rateLimiter
}

// New opens state, makes sure the admin key and VAPID keys exist, and
// returns a ready server.
func New(cfg *Config, static fs.FS, version string) (*Server, error) {
	st, err := OpenStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg: cfg, store: st, pusher: NewPusher(cfg.VAPIDSubject), static: static,
		version: version, now: time.Now, pairs: map[string]*pairRequest{},
		limRegister:   newRateLimiter(10, time.Minute),
		limNotify:     newRateLimiter(cfg.NotifyPerIP, time.Minute),
		limGlobal:     newRateLimiter(cfg.NotifyGlobal, time.Minute),
		limAPI:        newRateLimiter(cfg.APIPerIP, time.Minute),
		limPair:       newRateLimiter(5, time.Minute),
		limPairStatus: newRateLimiter(60, time.Minute),
		limAuthFail:   newRateLimiter(30, time.Minute),
	}
	if err := s.ensureAdminKey(); err != nil {
		return nil, err
	}
	if cfg.ReceiverAuth == "mtls" {
		ca, created, err := loadOrCreateCA(cfg.DataDir)
		if err != nil {
			return nil, fmt.Errorf("client CA: %w", err)
		}
		if created {
			log.Printf("generated client CA: %s", CACertPath(cfg.DataDir))
		}
		s.ca = ca
	}
	err = st.Update(func(state *State) error {
		if state.VAPID.Public != "" {
			return nil
		}
		k, err := GenerateVAPID()
		if err != nil {
			return err
		}
		state.VAPID = k
		log.Printf("generated VAPID keys")
		return nil
	})
	return s, err
}

// ensureAdminKey creates an admin key on first start. With ADMIN_KEY set,
// its hash is used and nothing is written.
func (s *Server) ensureAdminKey() error {
	if s.cfg.AdminKey != "" {
		return nil
	}
	if _, err := os.Stat(filepath.Join(s.cfg.DataDir, adminHashFile)); err == nil {
		return nil
	}
	_, err := ResetAdminKey(s.cfg.DataDir)
	if err == nil {
		log.Printf("generated admin key: %s", filepath.Join(s.cfg.DataDir, adminKeyFile))
	}
	return err
}

// ResetAdminKey writes a new admin key and its hash. Device tokens are not
// affected. A running server picks up the new hash immediately.
func ResetAdminKey(dataDir string) (string, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return "", err
	}
	key := NewSecret()
	if err := writeFileAtomic(filepath.Join(dataDir, adminKeyFile), []byte(key+"\n"), 0o600); err != nil {
		return "", err
	}
	if err := writeFileAtomic(filepath.Join(dataDir, adminHashFile), []byte(HashSecret(key)+"\n"), 0o600); err != nil {
		return "", err
	}
	return key, nil
}

func (s *Server) adminKeyHash() string {
	if s.cfg.AdminKey != "" {
		return HashSecret(s.cfg.AdminKey)
	}
	b, err := os.ReadFile(filepath.Join(s.cfg.DataDir, adminHashFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Handler returns the full HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/vapid", s.handleVAPID)
	mux.HandleFunc("POST /api/register", s.handleRegister)
	mux.HandleFunc("POST /api/notify", s.handleNotify)
	mux.HandleFunc("POST /api/pair/request", s.handlePairRequest)
	mux.HandleFunc("POST /api/pair/status", s.handlePairStatus)

	admin := func(pattern string, h func(http.ResponseWriter, *http.Request, actor)) {
		mux.HandleFunc(pattern, s.requireAdmin(h))
	}
	admin("GET /api/admin/me", s.handleMe)
	admin("POST /api/admin/subscribe", s.handleSubscribe)
	admin("GET /api/admin/senders", s.handleListSenders)
	admin("POST /api/admin/senders", s.handleCreateSender)
	admin("POST /api/admin/senders/{id}/revoke", s.handleRevokeSender)
	admin("DELETE /api/admin/senders/{id}", s.handleDeleteSender)
	admin("DELETE /api/admin/pending/{id}", s.handleDeletePending)
	admin("GET /api/admin/devices", s.handleListDevices)
	admin("POST /api/admin/certs", s.handleIssueCert)
	admin("POST /api/admin/devices", s.handleAddDevice)
	admin("POST /api/admin/pair/approve", s.handlePairApprove)
	admin("DELETE /api/admin/pair/{id}", s.handlePairReject)
	admin("POST /api/admin/devices/{id}/revoke", s.handleRevokeDevice)
	admin("DELETE /api/admin/devices/{id}", s.handleDeleteDevice)
	admin("GET /api/admin/history", s.handleHistory)
	admin("DELETE /api/admin/history", s.handleClearHistory)
	admin("POST /api/admin/test", s.handleTest)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "not found")
	})

	files := http.FileServer(http.FS(s.static))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sw.js":
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Service-Worker-Allowed", "/")
		case "/", "/index.html", "/manifest.webmanifest":
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// ---- helpers ----

type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func errStatus(status int, format string, a ...any) error {
	return &apiError{status: status, msg: fmt.Sprintf(format, a...)}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeError(w http.ResponseWriter, err error) {
	var ae *apiError
	if errors.As(err, &ae) {
		writeErr(w, ae.status, ae.msg)
		return
	}
	log.Printf("internal error: %v", err)
	writeErr(w, http.StatusInternalServerError, "internal error")
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, requestMaxBody)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return nil // empty body: leave defaults
		}
		return errStatus(http.StatusBadRequest, "invalid JSON body")
	}
	return nil
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (s *Server) limited(w http.ResponseWriter, r *http.Request, rl *rateLimiter) bool {
	if rl.allow(clientIP(r, s.cfg.TrustProxy), s.now()) {
		return false
	}
	w.Header().Set("Retry-After", "60")
	writeErr(w, http.StatusTooManyRequests, "rate limit exceeded")
	return true
}

func truncRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func cleanName(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	return truncRunes(s, maxNameRunes)
}

// parseWebURL accepts absolute http(s) URLs only.
func parseWebURL(raw string) (*url.URL, error) {
	if raw == "" || len(raw) > maxURLBytes {
		return nil, errors.New("bad url")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("bad url")
	}
	return u, nil
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func deviceNameFromUA(ua string) string {
	switch {
	case strings.Contains(ua, "iPhone"):
		return "iPhone"
	case strings.Contains(ua, "iPad"):
		return "iPad"
	case strings.Contains(ua, "Android"):
		return "Android"
	case strings.Contains(ua, "Windows"):
		return "Windows PC"
	case strings.Contains(ua, "Macintosh"):
		return "Mac"
	case strings.Contains(ua, "Linux"):
		return "Linux"
	}
	return "Device"
}

// ---- auth ----

type actor struct {
	Admin    bool   // authenticated with the admin key
	DeviceID string // device id, or "admin"
}

// requireAdmin authenticates receivers (the app) and the local CLI.
//
//   - The admin key (Bearer) always works. Through nginx it's only reachable
//     with a client certificate anyway; it's meant for the CLI on the host.
//   - mtls: nginx verified a client certificate and passes its fingerprint,
//     together with PROXY_SECRET so local processes can't forge the headers.
//   - cloudflare: Cloudflare verified the client certificate; a Cloudflare
//     transform rule passes its SHA-256 fingerprint and CF_EDGE_SECRET (so
//     requests routed through someone else's Cloudflare zone are refused),
//     and nginx adds PROXY_SECRET.
//   - token: a device token from pairing.
//   - none: no check.
func (s *Server) requireAdmin(h func(http.ResponseWriter, *http.Request, actor)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.limited(w, r, s.limAPI) {
			return
		}
		if s.cfg.ReceiverAuth == "none" {
			h(w, r, actor{Admin: true, DeviceID: openDeviceID})
			return
		}
		tok := bearer(r)
		if tok != "" {
			if ah := s.adminKeyHash(); ah != "" && subtle.ConstantTimeCompare([]byte(HashSecret(tok)), []byte(ah)) == 1 {
				h(w, r, actor{Admin: true, DeviceID: adminDeviceID})
				return
			}
		}
		var dev *Device
		status, msg := http.StatusUnauthorized, "unauthorized"
		switch s.cfg.ReceiverAuth {
		case "mtls":
			status, msg = http.StatusForbidden, "client certificate not recognised"
			fp := normalizeFingerprint(r.Header.Get("X-Client-Cert-Fingerprint"))
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-NotifyHub-Proxy")), []byte(s.cfg.ProxySecret)) == 1 &&
				r.Header.Get("X-Client-Verify") == "SUCCESS" && fp != "" {
				s.store.Read(func(st *State) {
					for _, d := range st.Devices {
						if !d.Revoked && d.CertFingerprint == fp {
							dev = d
							break
						}
					}
				})
			}
		case "cloudflare":
			status, msg = http.StatusForbidden, "client certificate not recognised"
			fp := normalizeFingerprint(r.Header.Get("X-NotifyHub-Cert-Sha256"))
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-NotifyHub-Proxy")), []byte(s.cfg.ProxySecret)) == 1 &&
				subtle.ConstantTimeCompare([]byte(r.Header.Get("X-NotifyHub-Edge")), []byte(s.cfg.EdgeSecret)) == 1 &&
				len(fp) == 64 {
				s.store.Read(func(st *State) {
					for _, d := range st.Devices {
						if !d.Revoked && d.CertSHA256 == fp {
							dev = d
							break
						}
					}
				})
			}
		case "token":
			if tok != "" {
				hash := HashSecret(tok)
				s.store.Read(func(st *State) {
					for _, d := range st.Devices {
						if !d.Revoked && d.TokenHash != "" && d.TokenHash == hash {
							dev = d
							break
						}
					}
				})
			}
		}
		if dev != nil {
			s.touchDevice(dev.ID)
			h(w, r, actor{DeviceID: dev.ID})
			return
		}
		if s.limited(w, r, s.limAuthFail) {
			return
		}
		writeErr(w, status, msg)
	}
}

// touchDevice records LastSeen, saving at most every five minutes.
func (s *Server) touchDevice(id string) {
	now := s.now()
	stale := false
	s.store.Read(func(st *State) {
		for _, d := range st.Devices {
			if d.ID == id {
				stale = now.Sub(d.LastSeen) > 5*time.Minute
			}
		}
	})
	if !stale {
		return
	}
	s.store.Update(func(st *State) error {
		for _, d := range st.Devices {
			if d.ID == id {
				d.LastSeen = now
			}
		}
		return nil
	})
}

// ---- public endpoints ----

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": s.version})
}

func (s *Server) handleVAPID(w http.ResponseWriter, r *http.Request) {
	var pub string
	s.store.Read(func(st *State) { pub = st.VAPID.Public })
	writeJSON(w, http.StatusOK, map[string]string{"publicKey": pub})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, s.limRegister) {
		return
	}
	var in struct {
		Token string `json:"token"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	if in.Token == "" {
		writeErr(w, http.StatusBadRequest, "token is required")
		return
	}
	hash := HashSecret(in.Token)
	key := NewSecret()
	var sender *Sender
	err := s.store.Update(func(st *State) error {
		now := s.now()
		var keep []*PendingSender
		var found *PendingSender
		for _, p := range st.PendingSenders {
			switch {
			case p.TokenHash == hash && now.Before(p.ExpiresAt):
				found = p
			case now.Before(p.ExpiresAt):
				keep = append(keep, p)
			}
		}
		st.PendingSenders = keep
		if found == nil {
			return errStatus(http.StatusUnauthorized, "invalid or expired token")
		}
		sender = &Sender{ID: newID(), Name: found.Name, URL: found.URL, KeyHash: HashSecret(key), CreatedAt: now}
		st.Senders = append(st.Senders, sender)
		return nil
	})
	if err != nil {
		writeError(w, err)
		return
	}
	log.Printf("sender registered: %s (%s)", sender.Name, sender.ID)
	writeJSON(w, http.StatusOK, map[string]string{"senderId": sender.ID, "name": sender.Name, "key": key})
}

func (s *Server) handleNotify(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, s.limNotify) {
		return
	}
	var sender Sender
	ok := false
	if tok := bearer(r); tok != "" {
		hash := HashSecret(tok)
		s.store.Read(func(st *State) {
			for _, x := range st.Senders {
				if x.KeyHash == hash && !x.Revoked {
					sender, ok = *x, true
					break
				}
			}
		})
	}
	if !ok && s.cfg.SenderAuth == "key" {
		writeErr(w, http.StatusUnauthorized, "invalid, revoked or missing sender key")
		return
	}
	var in struct {
		Sender string `json:"sender"` // name for unauthenticated sends (SENDER_AUTH=none)
		Title  string `json:"title"`
		Body   string `json:"body"`
		URL    string `json:"url"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	body := strings.TrimSpace(in.Body)
	if body == "" {
		writeErr(w, http.StatusBadRequest, "body is required")
		return
	}
	var target string
	if ok {
		// Registered sender: links may only point at its own origin.
		target = sender.URL
		if in.URL != "" {
			base, err1 := url.Parse(sender.URL)
			u, err2 := parseWebURL(in.URL)
			if err1 == nil && err2 == nil && sameOrigin(u, base) {
				target = u.String()
			}
		}
	} else {
		// Unauthenticated send (SENDER_AUTH=none): any http(s) link, else the hub.
		sender.Name = cleanName(in.Sender)
		if sender.Name == "" {
			sender.Name = "Notify Hub"
		}
		target = "/"
		if u, err := parseWebURL(in.URL); err == nil {
			target = u.String()
		}
	}
	// Hub-wide cap, so many IPs together can't flood the devices. Checked
	// last, so rejected requests don't use up the budget.
	if !s.limGlobal.allow("*", s.now()) {
		w.Header().Set("Retry-After", "60")
		writeErr(w, http.StatusTooManyRequests, "hub-wide notification limit reached")
		return
	}
	msg, err := s.deliver(r.Context(), sender.ID, sender.Name,
		truncRunes(strings.TrimSpace(in.Title), maxTitleRunes), truncRunes(body, maxBodyRunes), target)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": msg.ID, "sent": msg.Sent, "delivered": msg.Delivered})
}

// deliver pushes a message to every subscription and records it in history.
func (s *Server) deliver(ctx context.Context, senderID, senderName, title, body, target string) (*Message, error) {
	msg := &Message{ID: newID(), SenderID: senderID, SenderName: senderName, Title: title,
		Body: body, URL: target, CreatedAt: s.now()}
	var subs []Subscription
	var keys VAPIDKeys
	s.store.Read(func(st *State) {
		keys = st.VAPID
		for _, x := range st.Subscriptions {
			subs = append(subs, *x)
		}
	})
	full := senderName
	if title != "" {
		full += " · " + title
	}
	payload := encodePayload(pushPayload{ID: msg.ID, Title: full, Body: body, URL: target, TS: msg.CreatedAt.UnixMilli()})

	// Delivery shouldn't be cut short if the sender disconnects.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	res := s.pusher.Send(ctx, keys, subs, payload)
	msg.Sent, msg.Delivered = res.sent, res.delivered

	gone := map[string]bool{}
	for _, id := range res.gone {
		gone[id] = true
	}
	err := s.store.Update(func(st *State) error {
		if len(gone) > 0 {
			var keep []*Subscription
			for _, x := range st.Subscriptions {
				if !gone[x.ID] {
					keep = append(keep, x)
				}
			}
			st.Subscriptions = keep
		}
		for _, x := range st.Senders {
			if x.ID == senderID {
				x.LastUsed = msg.CreatedAt
				x.Count++
			}
		}
		st.History = append(st.History, msg)
		if n := len(st.History) - s.cfg.HistoryMax; n > 0 {
			st.History = append([]*Message(nil), st.History[n:]...)
		}
		return nil
	})
	if len(gone) > 0 {
		log.Printf("removed %d expired subscription(s)", len(gone))
	}
	return msg, err
}

// ---- pairing ----

func (s *Server) cleanPairsLocked(now time.Time) {
	for id, p := range s.pairs {
		if !now.Before(p.ExpiresAt) {
			delete(s.pairs, id)
		}
	}
}

func (s *Server) newDevice(name, ua string) (*Device, string, error) {
	token := NewSecret()
	d := &Device{ID: newID(), Name: name, UserAgent: truncRunes(ua, 200), TokenHash: HashSecret(token), CreatedAt: s.now()}
	err := s.store.Update(func(st *State) error {
		st.Devices = append(st.Devices, d)
		return nil
	})
	return d, token, err
}

func (s *Server) handlePairRequest(w http.ResponseWriter, r *http.Request) {
	if s.cfg.ReceiverAuth != "token" {
		writeErr(w, http.StatusNotFound, "pairing is only used with RECEIVER_AUTH=token")
		return
	}
	if s.limited(w, r, s.limPair) {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	ua := r.UserAgent()
	name := cleanName(in.Name)
	if name == "" {
		name = deviceNameFromUA(ua)
	}
	if s.cfg.AutoPair {
		d, token, err := s.newDevice(name, ua)
		if err != nil {
			writeError(w, err)
			return
		}
		log.Printf("device auto-paired: %s (%s)", d.Name, d.ID)
		writeJSON(w, http.StatusOK, map[string]string{"status": "approved", "token": token, "deviceId": d.ID})
		return
	}

	now := s.now()
	poll := NewSecret()
	s.pmu.Lock()
	defer s.pmu.Unlock()
	s.cleanPairsLocked(now)
	if len(s.pairs) >= s.cfg.MaxPending {
		writeErr(w, http.StatusTooManyRequests, "too many pending pairing requests")
		return
	}
	codes := map[string]bool{}
	for _, p := range s.pairs {
		codes[p.Code] = true
	}
	code := newCode()
	for codes[code] {
		code = newCode()
	}
	p := &pairRequest{ID: newID(), Code: code, PollHash: HashSecret(poll), Name: name,
		UserAgent: truncRunes(ua, 200), ExpiresAt: now.Add(s.cfg.PairTTL)}
	s.pairs[p.ID] = p
	log.Printf("pairing requested: code %s (%s)", p.Code, p.Name)
	writeJSON(w, http.StatusOK, map[string]any{"status": "pending", "id": p.ID, "poll": poll, "code": p.Code, "expiresAt": p.ExpiresAt})
}

func (s *Server) handlePairStatus(w http.ResponseWriter, r *http.Request) {
	if s.cfg.ReceiverAuth != "token" {
		writeErr(w, http.StatusNotFound, "pairing is only used with RECEIVER_AUTH=token")
		return
	}
	if s.limited(w, r, s.limPairStatus) {
		return
	}
	var in struct {
		ID   string `json:"id"`
		Poll string `json:"poll"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	s.pmu.Lock()
	p := s.pairs[in.ID]
	if p == nil || subtle.ConstantTimeCompare([]byte(HashSecret(in.Poll)), []byte(p.PollHash)) != 1 {
		s.pmu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{"status": "expired"})
		return
	}
	if !s.now().Before(p.ExpiresAt) {
		delete(s.pairs, p.ID)
		s.pmu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{"status": "expired"})
		return
	}
	if p.DeviceID == "" {
		s.pmu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{"status": "pending"})
		return
	}
	// Approved: hand out the token exactly once.
	delete(s.pairs, p.ID)
	s.pmu.Unlock()

	token := NewSecret()
	err := s.store.Update(func(st *State) error {
		for _, d := range st.Devices {
			if d.ID == p.DeviceID && !d.Revoked && d.TokenHash == "" {
				d.TokenHash = HashSecret(token)
				return nil
			}
		}
		return errStatus(http.StatusGone, "device was removed")
	})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "approved", "token": token, "deviceId": p.DeviceID})
}

func (s *Server) handlePairApprove(w http.ResponseWriter, r *http.Request, a actor) {
	var in struct {
		Code string `json:"code"`
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	code := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(in.Code), "-", ""))
	s.pmu.Lock()
	s.cleanPairsLocked(s.now())
	var p *pairRequest
	for _, x := range s.pairs {
		if x.DeviceID == "" && ((in.ID != "" && x.ID == in.ID) || (code != "" && x.Code == code)) {
			p = x
			break
		}
	}
	if p == nil {
		s.pmu.Unlock()
		writeErr(w, http.StatusNotFound, "no pending request with that code")
		return
	}
	name := cleanName(in.Name)
	if name == "" {
		name = p.Name
	}
	// The device gets its token when it next polls.
	d := &Device{ID: newID(), Name: name, UserAgent: p.UserAgent, CreatedAt: s.now()}
	if err := s.store.Update(func(st *State) error {
		st.Devices = append(st.Devices, d)
		return nil
	}); err != nil {
		s.pmu.Unlock()
		writeError(w, err)
		return
	}
	p.DeviceID = d.ID
	s.pmu.Unlock()
	log.Printf("pairing approved: %s (%s)", d.Name, d.ID)
	writeJSON(w, http.StatusOK, map[string]string{"deviceId": d.ID, "name": d.Name})
}

func (s *Server) handlePairReject(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("id")
	s.pmu.Lock()
	_, ok := s.pairs[id]
	delete(s.pairs, id)
	s.pmu.Unlock()
	if !ok {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- admin endpoints ----

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, a actor) {
	out := map[string]any{"admin": a.Admin, "senderAuth": s.cfg.SenderAuth, "receiverAuth": s.cfg.ReceiverAuth,
		"autoPair": s.cfg.AutoPair, "version": s.version}
	s.store.Read(func(st *State) {
		n, subs := 0, 0
		for _, d := range st.Devices {
			if !d.Revoked {
				n++
			}
			if d.ID == a.DeviceID {
				out["device"] = map[string]any{"id": d.ID, "name": d.Name, "createdAt": d.CreatedAt, "certNotAfter": d.CertNotAfter}
			}
		}
		for _, x := range st.Subscriptions {
			if x.DeviceID == a.DeviceID {
				subs++
			}
		}
		out["deviceCount"] = n
		out["subscriptions"] = subs
	})
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleSubscribe(w http.ResponseWriter, r *http.Request, a actor) {
	var in struct {
		Subscription struct {
			Endpoint string `json:"endpoint"`
			Keys     struct {
				P256dh string `json:"p256dh"`
				Auth   string `json:"auth"`
			} `json:"keys"`
		} `json:"subscription"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	sub := in.Subscription
	u, err := url.Parse(sub.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || len(sub.Endpoint) > 2048 ||
		sub.Keys.P256dh == "" || sub.Keys.Auth == "" || len(sub.Keys.P256dh) > 200 || len(sub.Keys.Auth) > 100 {
		writeErr(w, http.StatusBadRequest, "invalid push subscription")
		return
	}
	var id string
	err = s.store.Update(func(st *State) error {
		var keep []*Subscription
		count := 0
		for _, x := range st.Subscriptions {
			if x.Endpoint == sub.Endpoint {
				continue // replaced below, possibly for a different device
			}
			if x.DeviceID == a.DeviceID {
				count++
			}
			keep = append(keep, x)
		}
		if count >= maxSubsPerDev {
			return errStatus(http.StatusConflict, "too many subscriptions for this device")
		}
		ns := &Subscription{ID: newID(), DeviceID: a.DeviceID, Endpoint: sub.Endpoint,
			P256dh: sub.Keys.P256dh, Auth: sub.Keys.Auth, CreatedAt: s.now()}
		st.Subscriptions = append(keep, ns)
		id = ns.ID
		return nil
	})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id})
}

type senderView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	CreatedAt time.Time `json:"createdAt"`
	LastUsed  time.Time `json:"lastUsed,omitempty"`
	Count     int       `json:"count"`
	Revoked   bool      `json:"revoked"`
}

type pendingView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (s *Server) handleListSenders(w http.ResponseWriter, r *http.Request, a actor) {
	senders := []senderView{}
	pending := []pendingView{}
	now := s.now()
	s.store.Read(func(st *State) {
		for _, x := range st.Senders {
			senders = append(senders, senderView{x.ID, x.Name, x.URL, x.CreatedAt, x.LastUsed, x.Count, x.Revoked})
		}
		for _, p := range st.PendingSenders {
			if now.Before(p.ExpiresAt) {
				pending = append(pending, pendingView{p.ID, p.Name, p.URL, p.ExpiresAt})
			}
		}
	})
	writeJSON(w, http.StatusOK, map[string]any{"senders": senders, "pending": pending})
}

func (s *Server) handleCreateSender(w http.ResponseWriter, r *http.Request, a actor) {
	var in struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	name := cleanName(in.Name)
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	u, err := parseWebURL(strings.TrimSpace(in.URL))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "url must be an absolute http(s) URL")
		return
	}
	token := NewSecret()
	now := s.now()
	p := &PendingSender{ID: newID(), Name: name, URL: u.String(), TokenHash: HashSecret(token),
		CreatedAt: now, ExpiresAt: now.Add(s.cfg.TokenTTL)}
	err = s.store.Update(func(st *State) error {
		var keep []*PendingSender
		for _, x := range st.PendingSenders {
			if now.Before(x.ExpiresAt) {
				keep = append(keep, x)
			}
		}
		st.PendingSenders = append(keep, p)
		return nil
	})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": p.ID, "name": p.Name, "url": p.URL, "token": token, "expiresAt": p.ExpiresAt})
}

func (s *Server) handleRevokeSender(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("id")
	s.mutate(w, func(st *State) error {
		for _, x := range st.Senders {
			if x.ID == id {
				x.Revoked = true
				return nil
			}
		}
		return errStatus(http.StatusNotFound, "not found")
	})
}

func (s *Server) handleDeleteSender(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("id")
	s.mutate(w, func(st *State) error {
		for i, x := range st.Senders {
			if x.ID == id {
				st.Senders = append(st.Senders[:i], st.Senders[i+1:]...)
				return nil
			}
		}
		return errStatus(http.StatusNotFound, "not found")
	})
}

func (s *Server) handleDeletePending(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("id")
	s.mutate(w, func(st *State) error {
		for i, x := range st.PendingSenders {
			if x.ID == id {
				st.PendingSenders = append(st.PendingSenders[:i], st.PendingSenders[i+1:]...)
				return nil
			}
		}
		return errStatus(http.StatusNotFound, "not found")
	})
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request, a actor) {
	type devView struct {
		ID            string    `json:"id"`
		Name          string    `json:"name"`
		UserAgent     string    `json:"userAgent"`
		CreatedAt     time.Time `json:"createdAt"`
		LastSeen      time.Time `json:"lastSeen,omitempty"`
		Revoked       bool      `json:"revoked"`
		Subscriptions int       `json:"subscriptions"`
		Current       bool      `json:"current"`
		CertNotAfter  time.Time `json:"certNotAfter,omitempty"`
	}
	type pairView struct {
		ID        string    `json:"id"`
		Code      string    `json:"code"`
		Name      string    `json:"name"`
		UserAgent string    `json:"userAgent"`
		ExpiresAt time.Time `json:"expiresAt"`
	}
	devices := []devView{}
	s.store.Read(func(st *State) {
		subs := map[string]int{}
		for _, x := range st.Subscriptions {
			subs[x.DeviceID]++
		}
		if n := subs[adminDeviceID]; n > 0 {
			devices = append(devices, devView{ID: adminDeviceID, Name: "Admin key", Subscriptions: n, Current: a.DeviceID == adminDeviceID})
		}
		if n := subs[openDeviceID]; n > 0 {
			devices = append(devices, devView{ID: openDeviceID, Name: "Browsers (RECEIVER_AUTH=none)", Subscriptions: n, Current: a.DeviceID == openDeviceID})
		}
		for _, d := range st.Devices {
			if d.TokenHash == "" && d.CertFingerprint == "" && d.CertSHA256 == "" && !d.Revoked {
				continue // approved but token not collected yet
			}
			devices = append(devices, devView{d.ID, d.Name, d.UserAgent, d.CreatedAt, d.LastSeen, d.Revoked, subs[d.ID], d.ID == a.DeviceID, d.CertNotAfter})
		}
	})
	pairs := []pairView{}
	s.pmu.Lock()
	s.cleanPairsLocked(s.now())
	for _, p := range s.pairs {
		if p.DeviceID == "" {
			pairs = append(pairs, pairView{p.ID, p.Code, p.Name, p.UserAgent, p.ExpiresAt})
		}
	}
	s.pmu.Unlock()
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].ExpiresAt.Before(pairs[j].ExpiresAt) })
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices, "pairRequests": pairs})
}

// handleIssueCert creates a device and its client certificate. The PKCS#12
// file and its password are returned once and not stored.
func (s *Server) handleIssueCert(w http.ResponseWriter, r *http.Request, a actor) {
	if s.ca == nil {
		msg := "certificates are only issued with RECEIVER_AUTH=mtls"
		if s.cfg.ReceiverAuth == "cloudflare" {
			msg = "with RECEIVER_AUTH=cloudflare, create the certificate in the Cloudflare dashboard and register it with POST /api/admin/devices (notifyhub device add)"
		}
		writeErr(w, http.StatusNotFound, msg)
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	name := cleanName(in.Name)
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	c, err := s.ca.issue(name, s.cfg.CertValidity)
	if err != nil {
		writeError(w, err)
		return
	}
	d := &Device{ID: newID(), Name: name, CertFingerprint: c.Fingerprint, CertSHA256: c.SHA256, CertNotAfter: c.NotAfter, CreatedAt: s.now()}
	if err := s.store.Update(func(st *State) error {
		st.Devices = append(st.Devices, d)
		return nil
	}); err != nil {
		writeError(w, err)
		return
	}
	log.Printf("client certificate issued: %s (%s, fingerprint %s)", d.Name, d.ID, c.Fingerprint)
	writeJSON(w, http.StatusOK, map[string]any{
		"deviceId": d.ID, "name": d.Name, "fingerprint": c.Fingerprint, "notAfter": c.NotAfter,
		"password": c.Password, "p12": c.P12, // []byte encodes as base64
	})
}

// handleAddDevice registers a device by a client certificate issued
// elsewhere (e.g. by Cloudflare). Only the public certificate is sent; the
// device is recognised by its fingerprint.
func (s *Server) handleAddDevice(w http.ResponseWriter, r *http.Request, a actor) {
	if s.cfg.ReceiverAuth != "cloudflare" && s.cfg.ReceiverAuth != "mtls" {
		writeErr(w, http.StatusNotFound, "devices are added by certificate only with RECEIVER_AUTH=cloudflare or mtls")
		return
	}
	var in struct {
		Name string `json:"name"`
		Cert string `json:"cert"` // PEM
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	name := cleanName(in.Name)
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	cert, err := parseClientCertPEM(in.Cert)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "cert must be a PEM certificate: "+err.Error())
		return
	}
	if s.now().After(cert.NotAfter) {
		writeErr(w, http.StatusBadRequest, "certificate has expired")
		return
	}
	if strings.Contains(in.Cert, "PRIVATE KEY") {
		// Not stored, but tell the user it shouldn't travel around.
		log.Printf("warning: a private key was sent along with the certificate for %q; it was ignored", name)
	}
	d := &Device{ID: newID(), Name: name, CertFingerprint: Fingerprint(cert.Raw), CertSHA256: FingerprintSHA256(cert.Raw),
		CertNotAfter: cert.NotAfter, CreatedAt: s.now()}
	err = s.store.Update(func(st *State) error {
		for _, x := range st.Devices {
			if !x.Revoked && x.CertSHA256 == d.CertSHA256 {
				return errStatus(http.StatusConflict, "this certificate is already registered to %q", x.Name)
			}
		}
		st.Devices = append(st.Devices, d)
		return nil
	})
	if err != nil {
		writeError(w, err)
		return
	}
	log.Printf("device added by certificate: %s (%s, sha256 %s)", d.Name, d.ID, d.CertSHA256)
	writeJSON(w, http.StatusOK, map[string]any{"deviceId": d.ID, "name": d.Name, "sha256": d.CertSHA256, "notAfter": d.CertNotAfter})
}

func dropDeviceSubs(st *State, deviceID string) {
	var keep []*Subscription
	for _, x := range st.Subscriptions {
		if x.DeviceID != deviceID {
			keep = append(keep, x)
		}
	}
	st.Subscriptions = keep
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("id")
	s.mutate(w, func(st *State) error {
		if id == adminDeviceID || id == openDeviceID {
			dropDeviceSubs(st, id)
			return nil
		}
		for _, d := range st.Devices {
			if d.ID == id {
				d.Revoked = true
				d.TokenHash = "" // the cert fingerprint stays, so the revoked cert is recognised and refused
				dropDeviceSubs(st, id)
				return nil
			}
		}
		return errStatus(http.StatusNotFound, "not found")
	})
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("id")
	s.mutate(w, func(st *State) error {
		if id == adminDeviceID || id == openDeviceID {
			dropDeviceSubs(st, id)
			return nil
		}
		for i, d := range st.Devices {
			if d.ID == id {
				st.Devices = append(st.Devices[:i], st.Devices[i+1:]...)
				dropDeviceSubs(st, id)
				return nil
			}
		}
		return errStatus(http.StatusNotFound, "not found")
	})
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request, a actor) {
	msgs := []Message{}
	s.store.Read(func(st *State) {
		for i := len(st.History) - 1; i >= 0; i-- {
			msgs = append(msgs, *st.History[i])
		}
	})
	writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})
}

func (s *Server) handleClearHistory(w http.ResponseWriter, r *http.Request, a actor) {
	s.mutate(w, func(st *State) error {
		st.History = nil
		return nil
	})
}

func (s *Server) handleTest(w http.ResponseWriter, r *http.Request, a actor) {
	from := "the admin key"
	if a.DeviceID == openDeviceID {
		from = "the hub"
	}
	s.store.Read(func(st *State) {
		for _, d := range st.Devices {
			if d.ID == a.DeviceID {
				from = d.Name
			}
		}
	})
	msg, err := s.deliver(r.Context(), "", "Notify Hub", "Test", "Test notification from "+from+".", "/")
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": msg.ID, "sent": msg.Sent, "delivered": msg.Delivered})
}

func (s *Server) mutate(w http.ResponseWriter, fn func(st *State) error) {
	if err := s.store.Update(fn); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
