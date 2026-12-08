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
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const (
	maxBodyRunes   = 500
	maxTitleRunes  = 100
	maxDescRunes   = 10000
	maxNameRunes   = 60
	maxURLBytes    = 2048
	defaultTTL     = 3 * 24 * time.Hour // active time of a notification
	minTTL         = time.Minute
	maxTTL         = 90 * 24 * time.Hour
	archiveKeep    = 30 * 24 * time.Hour // archived notifications are deleted after this
	maxSubsPerSess = 10
	minPassword    = 8
	maxPassword    = 72 // bcrypt limit, in bytes
	adminKeyFile   = "admin-key.txt"
	adminHashFile  = "admin-key.sha256"
	requestMaxBody = 64 << 10
)

// bcryptCost is a variable so tests can lower it.
var bcryptCost = 12

var usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// Server is the Notify Hub HTTP server.
type Server struct {
	cfg     *Config
	store   *Store
	pusher  *Pusher
	static  fs.FS
	version string
	now     func() time.Time

	dummyHash []byte // compared against when the username doesn't exist

	limRegister *rateLimiter
	limNotify   *rateLimiter
	limGlobal   *rateLimiter
	limAPI      *rateLimiter
	limAuthFail *rateLimiter
	limLogin    *rateLimiter

	touchMu sync.Mutex
}

// New opens state, makes sure the admin key and VAPID keys exist, and
// returns a ready server.
func New(cfg *Config, static fs.FS, version string) (*Server, error) {
	st, err := OpenStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	dummy, err := bcrypt.GenerateFromPassword([]byte(NewSecret()[:40]), bcryptCost)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg: cfg, store: st, pusher: NewPusher(cfg.VAPIDSubject), static: static,
		version: version, now: time.Now, dummyHash: dummy,
		limRegister: newRateLimiter(10, time.Minute),
		limNotify:   newRateLimiter(cfg.NotifyPerIP, time.Minute),
		limGlobal:   newRateLimiter(cfg.NotifyGlobal, time.Minute),
		limAPI:      newRateLimiter(cfg.APIPerIP, time.Minute),
		limAuthFail: newRateLimiter(30, time.Minute),
		limLogin:    newRateLimiter(cfg.LoginPerIP, time.Minute),
	}
	if err := s.ensureAdminKey(); err != nil {
		return nil, err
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

// ---- admin key (local CLI only) ----

func (s *Server) ensureAdminKey() error {
	if s.cfg.AdminKey != "" {
		return nil
	}
	if _, err := os.Stat(filepath.Join(s.cfg.DataDir, adminHashFile)); err == nil {
		return nil
	}
	_, err := ResetAdminKey(s.cfg.DataDir)
	return err
}

// ResetAdminKey writes a new admin key (used by the local CLI) and its hash.
// A running server picks up the new hash immediately.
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

// ---- routes ----

// Handler returns the full HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// Public.
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/vapid", s.handleVAPID)
	mux.HandleFunc("POST /api/register", s.handleRegister)
	mux.HandleFunc("POST /api/notify", s.handleNotify)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("/mcp", s.handleMCP)

	// Any logged-in user (admins may pass ?user= to act on another user).
	user := func(pattern string, h func(http.ResponseWriter, *http.Request, actor)) {
		mux.HandleFunc(pattern, s.auth(h, false))
	}
	user("POST /api/logout", s.handleLogout)
	user("GET /api/me", s.handleMe)
	user("POST /api/me/password", s.handleChangeOwnPassword)
	user("GET /api/sessions", s.handleListSessions)
	user("DELETE /api/sessions/{id}", s.handleDeleteSession)
	user("POST /api/subscribe", s.handleSubscribe)
	user("GET /api/senders", s.handleListSenders)
	user("POST /api/senders", s.handleCreateSender)
	user("POST /api/senders/{id}/revoke", s.handleRevokeSender)
	user("DELETE /api/senders/{id}", s.handleDeleteSender)
	user("DELETE /api/pending/{id}", s.handleDeletePending)
	user("GET /api/history", s.handleHistory)
	user("DELETE /api/history", s.handleClearHistory)
	user("GET /api/messages/{id}", s.handleGetMessage)
	user("POST /api/messages/{id}/archive", s.handleArchiveMessage)
	user("DELETE /api/messages/{id}", s.handleDeleteMessage)
	user("POST /api/test", s.handleTest)

	// Admins only.
	admin := func(pattern string, h func(http.ResponseWriter, *http.Request, actor)) {
		mux.HandleFunc(pattern, s.auth(h, true))
	}
	admin("GET /api/users", s.handleListUsers)
	admin("POST /api/users", s.handleCreateUser)
	admin("DELETE /api/users/{name}", s.handleDeleteUser)
	admin("POST /api/users/{name}/password", s.handleSetUserPassword)
	admin("POST /api/users/{name}/role", s.handleSetUserRole)

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "not found")
	})

	files := http.FileServer(http.FS(s.static))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sw.js":
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Service-Worker-Allowed", "/")
		case "/", "/index.html", "/manifest.webmanifest", "/app.js", "/style.css":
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
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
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

// limited applies rl to key (the client IP when key is empty) and writes a
// 429 if the limit is reached.
func (s *Server) limited(w http.ResponseWriter, r *http.Request, rl *rateLimiter, key string) bool {
	if key == "" {
		key = clientIP(r, s.cfg.TrustProxy)
	}
	if rl.allow(key, s.now()) {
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
	return truncRunes(strings.Join(strings.Fields(s), " "), maxNameRunes)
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

func checkPassword(p string) error {
	if utf8.RuneCountInString(p) < minPassword {
		return errStatus(http.StatusBadRequest, "password must be at least %d characters", minPassword)
	}
	if len(p) > maxPassword {
		return errStatus(http.StatusBadRequest, "password must be at most %d bytes", maxPassword)
	}
	return nil
}

func hashPassword(p string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(p), bcryptCost)
	return string(h), err
}

func findUser(st *State, name string) *User {
	for _, u := range st.Users {
		if u.Name == name {
			return u
		}
	}
	return nil
}

// dropSessions removes the sessions of user (except keep, if set) and
// their push subscriptions.
func dropSessions(st *State, user, keep string) {
	gone := map[string]bool{}
	var sessions []*Session
	for _, x := range st.Sessions {
		if x.User == user && x.ID != keep {
			gone[x.ID] = true
			continue
		}
		sessions = append(sessions, x)
	}
	st.Sessions = sessions
	var subs []*Subscription
	for _, x := range st.Subscriptions {
		if !gone[x.SessionID] {
			subs = append(subs, x)
		}
	}
	st.Subscriptions = subs
}

// dropSession removes one session and its push subscriptions.
func dropSession(st *State, id string) {
	var sessions []*Session
	for _, x := range st.Sessions {
		if x.ID != id {
			sessions = append(sessions, x)
		}
	}
	st.Sessions = sessions
	var subs []*Subscription
	for _, x := range st.Subscriptions {
		if x.SessionID != id {
			subs = append(subs, x)
		}
	}
	st.Subscriptions = subs
}

// ---- auth ----

type actor struct {
	User      string // "" when authenticated with the admin key (local CLI)
	Role      string
	SessionID string
}

func (a actor) admin() bool { return a.Role == RoleAdmin }

// auth authenticates a session token (or the local admin key).
func (s *Server) auth(h func(http.ResponseWriter, *http.Request, actor), adminOnly bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.limited(w, r, s.limAPI, "") {
			return
		}
		tok := bearer(r)
		var a *actor
		if tok != "" {
			hash := HashSecret(tok)
			if ah := s.adminKeyHash(); ah != "" && subtle.ConstantTimeCompare([]byte(hash), []byte(ah)) == 1 {
				a = &actor{Role: RoleAdmin}
			} else {
				s.store.Read(func(st *State) {
					for _, x := range st.Sessions {
						if x.TokenHash == hash {
							if u := findUser(st, x.User); u != nil {
								a = &actor{User: u.Name, Role: u.Role, SessionID: x.ID}
							}
							break
						}
					}
				})
			}
		}
		if a == nil {
			if s.limited(w, r, s.limAuthFail, "") {
				return
			}
			writeErr(w, http.StatusUnauthorized, "not logged in")
			return
		}
		if adminOnly && !a.admin() {
			writeErr(w, http.StatusForbidden, "admins only")
			return
		}
		if a.SessionID != "" {
			s.touchSession(a.SessionID)
		}
		h(w, r, *a)
	}
}

// touchSession records LastSeen, saving at most every five minutes.
func (s *Server) touchSession(id string) {
	s.touchMu.Lock()
	defer s.touchMu.Unlock()
	now := s.now()
	stale := false
	s.store.Read(func(st *State) {
		for _, x := range st.Sessions {
			if x.ID == id {
				stale = now.Sub(x.LastSeen) > 5*time.Minute
			}
		}
	})
	if stale {
		s.store.Update(func(st *State) error {
			for _, x := range st.Sessions {
				if x.ID == id {
					x.LastSeen = now
				}
			}
			return nil
		})
	}
}

// target returns the user an endpoint acts on: ?user= (any user for
// admins, yourself otherwise) or the caller.
func (s *Server) target(r *http.Request, a actor) (string, error) {
	name := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("user")))
	if name == "" {
		if a.User == "" {
			return "", errStatus(http.StatusBadRequest, "user parameter is required")
		}
		return a.User, nil
	}
	if name != a.User && !a.admin() {
		return "", errStatus(http.StatusForbidden, "you can only access your own data")
	}
	exists := false
	s.store.Read(func(st *State) { exists = findUser(st, name) != nil })
	if !exists {
		return "", errStatus(http.StatusNotFound, "no such user")
	}
	return name, nil
}

// owns reports whether a may act on data belonging to user.
func owns(a actor, user string) bool { return a.admin() || a.User == user }

// ---- public endpoints ----

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": s.version})
}

func (s *Server) handleVAPID(w http.ResponseWriter, r *http.Request) {
	var pub string
	s.store.Read(func(st *State) { pub = st.VAPID.Public })
	writeJSON(w, http.StatusOK, map[string]string{"publicKey": pub})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, s.limLogin, "") {
		return
	}
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Device   string `json:"device"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	name := strings.ToLower(strings.TrimSpace(in.Username))
	if s.limited(w, r, s.limLogin, "user:"+name) {
		return
	}
	var hash []byte
	var role string
	noUsers := false
	s.store.Read(func(st *State) {
		noUsers = len(st.Users) == 0
		if u := findUser(st, name); u != nil {
			hash, role = []byte(u.PasswordHash), u.Role
		}
	})
	if noUsers {
		writeErr(w, http.StatusServiceUnavailable, "no users yet: create an admin on the server with: notifyhub user add NAME --admin")
		return
	}
	if hash == nil {
		bcrypt.CompareHashAndPassword(s.dummyHash, []byte(in.Password)) // same timing as a real check
		writeErr(w, http.StatusUnauthorized, "wrong username or password")
		return
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(in.Password)) != nil {
		writeErr(w, http.StatusUnauthorized, "wrong username or password")
		return
	}
	device := cleanName(in.Device)
	if device == "" {
		device = deviceNameFromUA(r.UserAgent())
	}
	token := NewSecret()
	now := s.now()
	sess := &Session{ID: newID(), User: name, Name: device, TokenHash: HashSecret(token),
		UserAgent: truncRunes(r.UserAgent(), 200), CreatedAt: now, LastSeen: now}
	if err := s.store.Update(func(st *State) error {
		if findUser(st, name) == nil {
			return errStatus(http.StatusUnauthorized, "wrong username or password")
		}
		st.Sessions = append(st.Sessions, sess)
		return nil
	}); err != nil {
		writeError(w, err)
		return
	}
	log.Printf("login: %s (%s)", name, device)
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "user": name, "role": role, "sessionId": sess.ID})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, s.limRegister, "") {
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
		if found == nil || findUser(st, found.User) == nil {
			return errStatus(http.StatusUnauthorized, "invalid or expired token")
		}
		sender = &Sender{ID: newID(), User: found.User, Name: found.Name, KeyHash: HashSecret(key), CreatedAt: now}
		st.Senders = append(st.Senders, sender)
		return nil
	})
	if err != nil {
		writeError(w, err)
		return
	}
	log.Printf("sender registered: %s for %s (%s)", sender.Name, sender.User, sender.ID)
	writeJSON(w, http.StatusOK, map[string]string{"senderId": sender.ID, "name": sender.Name, "key": key})
}

// senderByKey returns the active sender with this key.
func (s *Server) senderByKey(key string) (Sender, bool) {
	if key == "" {
		return Sender{}, false
	}
	hash := HashSecret(key)
	var sender Sender
	ok := false
	s.store.Read(func(st *State) {
		for _, x := range st.Senders {
			if x.KeyHash == hash && !x.Revoked && findUser(st, x.User) != nil {
				sender, ok = *x, true
				break
			}
		}
	})
	return sender, ok
}

// sendInput is what a sender sends, over REST or MCP.
type sendInput struct {
	Title       string `json:"title"`
	Body        string `json:"body"`
	Description string `json:"description"`
	URL         string `json:"url"`
	ExpiresIn   string `json:"expires_in"`
}

// parseTTL accepts Go durations ("90m", "12h", "1h30m") and days ("3d").
func parseTTL(v string) (time.Duration, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return defaultTTL, nil
	}
	var d time.Duration
	if strings.HasSuffix(v, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(v, "d"))
		if err != nil {
			return 0, errStatus(http.StatusBadRequest, "expires_in: use e.g. 30m, 12h or 3d")
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(v); err != nil {
			return 0, errStatus(http.StatusBadRequest, "expires_in: use e.g. 30m, 12h or 3d")
		}
	}
	if d < minTTL || d > maxTTL {
		return 0, errStatus(http.StatusBadRequest, "expires_in must be between 1m and 90d")
	}
	return d, nil
}

// send validates in and delivers it as sender.
func (s *Server) send(ctx context.Context, sender Sender, in sendInput) (*Message, error) {
	body := strings.TrimSpace(in.Body)
	if body == "" {
		return nil, errStatus(http.StatusBadRequest, "body is required")
	}
	link := ""
	if raw := strings.TrimSpace(in.URL); raw != "" {
		u, err := parseWebURL(raw)
		if err != nil {
			return nil, errStatus(http.StatusBadRequest, "url must be an absolute http(s) URL of at most %d bytes", maxURLBytes)
		}
		link = u.String()
	}
	desc := strings.TrimSpace(in.Description)
	if utf8.RuneCountInString(desc) > maxDescRunes {
		return nil, errStatus(http.StatusBadRequest, "description must be at most %d characters", maxDescRunes)
	}
	ttl, err := parseTTL(in.ExpiresIn)
	if err != nil {
		return nil, err
	}
	// Hub-wide cap, checked last so rejected requests don't use it up.
	if !s.limGlobal.allow("*", s.now()) {
		return nil, errStatus(http.StatusTooManyRequests, "hub-wide notification limit reached")
	}
	now := s.now()
	msg := &Message{ID: newID(), User: sender.User, SenderID: sender.ID, SenderName: sender.Name,
		Title: truncRunes(strings.TrimSpace(in.Title), maxTitleRunes), Body: truncRunes(body, maxBodyRunes),
		Description: desc, URL: link, CreatedAt: now, ExpiresAt: now.Add(ttl)}
	return msg, s.deliver(ctx, msg)
}

func (s *Server) handleNotify(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, s.limNotify, "") {
		return
	}
	sender, ok := s.senderByKey(bearer(r))
	if !ok {
		writeErr(w, http.StatusUnauthorized, "invalid, revoked or missing sender key")
		return
	}
	var in sendInput
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	msg, err := s.send(r.Context(), sender, in)
	if err != nil {
		if ae, ok := err.(*apiError); ok && ae.status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "60")
		}
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": msg.ID, "sent": msg.Sent, "delivered": msg.Delivered, "expiresAt": msg.ExpiresAt})
}

// deliver pushes msg to every subscription of msg.User and stores it in
// that user's history. Only the title and body go into the push; the
// description and link stay on the server.
func (s *Server) deliver(ctx context.Context, msg *Message) error {
	user := msg.User
	var subs []Subscription
	var keys VAPIDKeys
	s.store.Read(func(st *State) {
		keys = st.VAPID
		for _, x := range st.Subscriptions {
			if x.User == user {
				subs = append(subs, *x)
			}
		}
	})
	full := msg.SenderName
	if msg.Title != "" {
		full += " · " + msg.Title
	}
	payload := encodePayload(pushPayload{ID: msg.ID, Title: full, Body: msg.Body, TS: msg.CreatedAt.UnixMilli()})

	// Delivery shouldn't be cut short if the caller disconnects.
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
			if x.ID == msg.SenderID {
				x.LastUsed = msg.CreatedAt
				x.Count++
			}
		}
		st.History = append(st.History, msg)
		// Keep only the newest HistoryMax messages of this user.
		n := 0
		for _, m := range st.History {
			if m.User == user {
				n++
			}
		}
		if extra := n - s.cfg.HistoryMax; extra > 0 {
			var keep []*Message
			for _, m := range st.History {
				if m.User == user && extra > 0 {
					extra--
					continue
				}
				keep = append(keep, m)
			}
			st.History = keep
		}
		return nil
	})
	if len(gone) > 0 {
		log.Printf("removed %d expired subscription(s)", len(gone))
	}
	return err
}

// ---- own account ----

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, a actor) {
	if a.SessionID == "" {
		writeErr(w, http.StatusBadRequest, "not a logged-in device")
		return
	}
	s.mutate(w, func(st *State) error {
		dropSession(st, a.SessionID)
		return nil
	})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, a actor) {
	out := map[string]any{"user": a.User, "role": a.Role, "version": s.version, "subscriptions": 0}
	s.store.Read(func(st *State) {
		n := 0
		for _, x := range st.Sessions {
			if x.ID == a.SessionID && a.SessionID != "" {
				out["session"] = map[string]any{"id": x.ID, "name": x.Name}
			}
		}
		for _, x := range st.Subscriptions {
			if x.SessionID == a.SessionID && a.SessionID != "" {
				n++
			}
		}
		out["subscriptions"] = n
	})
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleChangeOwnPassword(w http.ResponseWriter, r *http.Request, a actor) {
	if a.User == "" {
		writeErr(w, http.StatusBadRequest, "log in as a user to change your password")
		return
	}
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	if s.limited(w, r, s.limLogin, "user:"+a.User) {
		return
	}
	var hash []byte
	s.store.Read(func(st *State) {
		if u := findUser(st, a.User); u != nil {
			hash = []byte(u.PasswordHash)
		}
	})
	if hash == nil || bcrypt.CompareHashAndPassword(hash, []byte(in.Current)) != nil {
		writeErr(w, http.StatusForbidden, "current password is wrong")
		return
	}
	if err := checkPassword(in.New); err != nil {
		writeError(w, err)
		return
	}
	newHash, err := hashPassword(in.New)
	if err != nil {
		writeError(w, err)
		return
	}
	s.mutate(w, func(st *State) error {
		u := findUser(st, a.User)
		if u == nil {
			return errStatus(http.StatusNotFound, "no such user")
		}
		u.PasswordHash = newHash
		dropSessions(st, a.User, a.SessionID) // other devices are logged out
		return nil
	})
}

// ---- sessions (logged-in devices) ----

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request, a actor) {
	user, err := s.target(r, a)
	if err != nil {
		writeError(w, err)
		return
	}
	type view struct {
		ID            string    `json:"id"`
		Name          string    `json:"name"`
		UserAgent     string    `json:"userAgent"`
		CreatedAt     time.Time `json:"createdAt"`
		LastSeen      time.Time `json:"lastSeen"`
		Subscriptions int       `json:"subscriptions"`
		Current       bool      `json:"current"`
	}
	out := []view{}
	s.store.Read(func(st *State) {
		subs := map[string]int{}
		for _, x := range st.Subscriptions {
			subs[x.SessionID]++
		}
		for _, x := range st.Sessions {
			if x.User == user {
				out = append(out, view{x.ID, x.Name, x.UserAgent, x.CreatedAt, x.LastSeen, subs[x.ID], x.ID == a.SessionID})
			}
		}
	})
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("id")
	s.mutate(w, func(st *State) error {
		for _, x := range st.Sessions {
			if x.ID == id && owns(a, x.User) {
				dropSession(st, id)
				return nil
			}
		}
		return errStatus(http.StatusNotFound, "not found")
	})
}

func (s *Server) handleSubscribe(w http.ResponseWriter, r *http.Request, a actor) {
	if a.SessionID == "" {
		writeErr(w, http.StatusBadRequest, "log in on the device to enable notifications")
		return
	}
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
				continue // replaced below, possibly for another session or user
			}
			if x.SessionID == a.SessionID {
				count++
			}
			keep = append(keep, x)
		}
		if count >= maxSubsPerSess {
			return errStatus(http.StatusConflict, "too many subscriptions for this device")
		}
		ns := &Subscription{ID: newID(), User: a.User, SessionID: a.SessionID, Endpoint: sub.Endpoint,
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

// ---- senders ----

func (s *Server) handleListSenders(w http.ResponseWriter, r *http.Request, a actor) {
	user, err := s.target(r, a)
	if err != nil {
		writeError(w, err)
		return
	}
	type senderView struct {
		ID        string    `json:"id"`
		Name      string    `json:"name"`
		CreatedAt time.Time `json:"createdAt"`
		LastUsed  time.Time `json:"lastUsed,omitempty"`
		Count     int       `json:"count"`
		Revoked   bool      `json:"revoked"`
	}
	type pendingView struct {
		ID        string    `json:"id"`
		Name      string    `json:"name"`
		ExpiresAt time.Time `json:"expiresAt"`
	}
	senders := []senderView{}
	pending := []pendingView{}
	now := s.now()
	s.store.Read(func(st *State) {
		for _, x := range st.Senders {
			if x.User == user {
				senders = append(senders, senderView{x.ID, x.Name, x.CreatedAt, x.LastUsed, x.Count, x.Revoked})
			}
		}
		for _, p := range st.PendingSenders {
			if p.User == user && now.Before(p.ExpiresAt) {
				pending = append(pending, pendingView{p.ID, p.Name, p.ExpiresAt})
			}
		}
	})
	writeJSON(w, http.StatusOK, map[string]any{"senders": senders, "pending": pending})
}

func (s *Server) handleCreateSender(w http.ResponseWriter, r *http.Request, a actor) {
	user, err := s.target(r, a)
	if err != nil {
		writeError(w, err)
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
	token := NewSecret()
	now := s.now()
	p := &PendingSender{ID: newID(), User: user, Name: name, TokenHash: HashSecret(token),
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
	writeJSON(w, http.StatusOK, map[string]any{"id": p.ID, "user": user, "name": p.Name, "token": token, "expiresAt": p.ExpiresAt})
}

func (s *Server) handleRevokeSender(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("id")
	s.mutate(w, func(st *State) error {
		for _, x := range st.Senders {
			if x.ID == id && owns(a, x.User) {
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
			if x.ID == id && owns(a, x.User) {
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
			if x.ID == id && owns(a, x.User) {
				st.PendingSenders = append(st.PendingSenders[:i], st.PendingSenders[i+1:]...)
				return nil
			}
		}
		return errStatus(http.StatusNotFound, "not found")
	})
}

// ---- history and test ----

// wantArchived reads ?state=active (default) or ?state=archived.
func wantArchived(r *http.Request) (bool, error) {
	switch r.URL.Query().Get("state") {
	case "", "active":
		return false, nil
	case "archived":
		return true, nil
	}
	return false, errStatus(http.StatusBadRequest, "state must be active or archived")
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request, a actor) {
	user, err := s.target(r, a)
	if err != nil {
		writeError(w, err)
		return
	}
	archived, err := wantArchived(r)
	if err != nil {
		writeError(w, err)
		return
	}
	msgs := []Message{}
	s.store.Read(func(st *State) {
		for i := len(st.History) - 1; i >= 0; i-- {
			if m := st.History[i]; m.User == user && m.archived() == archived {
				msgs = append(msgs, *m)
			}
		}
	})
	writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})
}

func (s *Server) handleClearHistory(w http.ResponseWriter, r *http.Request, a actor) {
	user, err := s.target(r, a)
	if err != nil {
		writeError(w, err)
		return
	}
	archived, err := wantArchived(r)
	if err != nil {
		writeError(w, err)
		return
	}
	s.mutate(w, func(st *State) error {
		var keep []*Message
		for _, m := range st.History {
			if m.User != user || m.archived() != archived {
				keep = append(keep, m)
			}
		}
		st.History = keep
		return nil
	})
}

func (s *Server) handleGetMessage(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("id")
	var msg *Message
	s.store.Read(func(st *State) {
		for _, m := range st.History {
			if m.ID == id && owns(a, m.User) {
				c := *m
				msg = &c
			}
		}
	})
	if msg == nil {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, msg)
}

func (s *Server) handleArchiveMessage(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("id")
	now := s.now()
	s.mutate(w, func(st *State) error {
		for _, m := range st.History {
			if m.ID == id && owns(a, m.User) {
				if !m.archived() {
					m.ArchivedAt = now
				}
				return nil
			}
		}
		return errStatus(http.StatusNotFound, "not found")
	})
}

func (s *Server) handleDeleteMessage(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("id")
	s.mutate(w, func(st *State) error {
		for i, m := range st.History {
			if m.ID == id && owns(a, m.User) {
				st.History = append(st.History[:i], st.History[i+1:]...)
				return nil
			}
		}
		return errStatus(http.StatusNotFound, "not found")
	})
}

// sweep archives notifications whose timer has run out and deletes those
// archived longer than archiveKeep.
func (s *Server) sweep(now time.Time) error {
	changed := false
	s.store.Read(func(st *State) {
		for _, m := range st.History {
			if m.ExpiresAt.IsZero() || (!m.archived() && !now.Before(m.ExpiresAt)) ||
				(m.archived() && !now.Before(m.ArchivedAt.Add(archiveKeep))) {
				changed = true
				return
			}
		}
	})
	if !changed {
		return nil
	}
	archived, deleted := 0, 0
	err := s.store.Update(func(st *State) error {
		var keep []*Message
		for _, m := range st.History {
			if m.ExpiresAt.IsZero() { // from before timers existed
				m.ExpiresAt = m.CreatedAt.Add(defaultTTL)
			}
			if !m.archived() && !now.Before(m.ExpiresAt) {
				m.ArchivedAt = m.ExpiresAt
				archived++
			}
			if m.archived() && !now.Before(m.ArchivedAt.Add(archiveKeep)) {
				deleted++
				continue
			}
			keep = append(keep, m)
		}
		st.History = keep
		return nil
	})
	if archived+deleted > 0 {
		log.Printf("notifications: %d archived, %d deleted", archived, deleted)
	}
	return err
}

// RunSweeper runs sweep every minute until ctx ends.
func (s *Server) RunSweeper(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if err := s.sweep(s.now()); err != nil {
			log.Printf("sweep: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) handleTest(w http.ResponseWriter, r *http.Request, a actor) {
	user, err := s.target(r, a)
	if err != nil {
		writeError(w, err)
		return
	}
	now := s.now()
	msg := &Message{ID: newID(), User: user, SenderName: "Notify Hub", Title: "Test",
		Body: "Test notification for " + user + ".", CreatedAt: now, ExpiresAt: now.Add(defaultTTL)}
	if err := s.deliver(r.Context(), msg); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": msg.ID, "sent": msg.Sent, "delivered": msg.Delivered})
}

// ---- users (admins) ----

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request, a actor) {
	type view struct {
		Name      string    `json:"name"`
		Role      string    `json:"role"`
		CreatedAt time.Time `json:"createdAt"`
		Sessions  int       `json:"sessions"`
		Senders   int       `json:"senders"`
	}
	out := []view{}
	s.store.Read(func(st *State) {
		for _, u := range st.Users {
			v := view{Name: u.Name, Role: u.Role, CreatedAt: u.CreatedAt}
			for _, x := range st.Sessions {
				if x.User == u.Name {
					v.Sessions++
				}
			}
			for _, x := range st.Senders {
				if x.User == u.Name {
					v.Senders++
				}
			}
			out = append(out, v)
		}
	})
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request, a actor) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	name := strings.ToLower(strings.TrimSpace(in.Username))
	if !usernameRe.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "username: 1-32 characters from a-z 0-9 . _ -, starting with a letter or digit")
		return
	}
	role := in.Role
	if role == "" {
		role = RoleUser
	}
	if role != RoleUser && role != RoleAdmin {
		writeErr(w, http.StatusBadRequest, "role must be user or admin")
		return
	}
	if err := checkPassword(in.Password); err != nil {
		writeError(w, err)
		return
	}
	hash, err := hashPassword(in.Password)
	if err != nil {
		writeError(w, err)
		return
	}
	err = s.store.Update(func(st *State) error {
		if findUser(st, name) != nil {
			return errStatus(http.StatusConflict, "user %s already exists", name)
		}
		first := len(st.Users) == 0
		st.Users = append(st.Users, &User{Name: name, Role: role, PasswordHash: hash, CreatedAt: s.now()})
		if first {
			// Senders, tokens and history from before users existed go to
			// the first user.
			for _, x := range st.Senders {
				if x.User == "" {
					x.User = name
				}
			}
			for _, x := range st.PendingSenders {
				if x.User == "" {
					x.User = name
				}
			}
			for _, x := range st.History {
				if x.User == "" {
					x.User = name
				}
			}
		}
		return nil
	})
	if err != nil {
		writeError(w, err)
		return
	}
	log.Printf("user created: %s (%s)", name, role)
	writeJSON(w, http.StatusOK, map[string]string{"user": name, "role": role})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request, a actor) {
	name := r.PathValue("name")
	s.mutate(w, func(st *State) error {
		u := findUser(st, name)
		if u == nil {
			return errStatus(http.StatusNotFound, "no such user")
		}
		if u.Role == RoleAdmin {
			admins := 0
			for _, x := range st.Users {
				if x.Role == RoleAdmin {
					admins++
				}
			}
			if admins == 1 {
				return errStatus(http.StatusConflict, "can't delete the last admin")
			}
		}
		var users []*User
		for _, x := range st.Users {
			if x.Name != name {
				users = append(users, x)
			}
		}
		st.Users = users
		dropSessions(st, name, "")
		var subs []*Subscription
		for _, x := range st.Subscriptions {
			if x.User != name {
				subs = append(subs, x)
			}
		}
		st.Subscriptions = subs
		var senders []*Sender
		for _, x := range st.Senders {
			if x.User != name {
				senders = append(senders, x)
			}
		}
		st.Senders = senders
		var pending []*PendingSender
		for _, x := range st.PendingSenders {
			if x.User != name {
				pending = append(pending, x)
			}
		}
		st.PendingSenders = pending
		var hist []*Message
		for _, x := range st.History {
			if x.User != name {
				hist = append(hist, x)
			}
		}
		st.History = hist
		log.Printf("user deleted: %s", name)
		return nil
	})
}

func (s *Server) handleSetUserPassword(w http.ResponseWriter, r *http.Request, a actor) {
	name := r.PathValue("name")
	var in struct {
		Password string `json:"password"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	if err := checkPassword(in.Password); err != nil {
		writeError(w, err)
		return
	}
	hash, err := hashPassword(in.Password)
	if err != nil {
		writeError(w, err)
		return
	}
	s.mutate(w, func(st *State) error {
		u := findUser(st, name)
		if u == nil {
			return errStatus(http.StatusNotFound, "no such user")
		}
		u.PasswordHash = hash
		keep := ""
		if a.User == name {
			keep = a.SessionID // an admin resetting their own password stays logged in here
		}
		dropSessions(st, name, keep)
		return nil
	})
}

// handleSetUserRole switches a user between user and admin. The hub always
// keeps at least one admin. The change applies to the user's existing
// logins immediately.
func (s *Server) handleSetUserRole(w http.ResponseWriter, r *http.Request, a actor) {
	name := r.PathValue("name")
	var in struct {
		Role string `json:"role"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	if in.Role != RoleUser && in.Role != RoleAdmin {
		writeErr(w, http.StatusBadRequest, "role must be user or admin")
		return
	}
	s.mutate(w, func(st *State) error {
		u := findUser(st, name)
		if u == nil {
			return errStatus(http.StatusNotFound, "no such user")
		}
		if u.Role == RoleAdmin && in.Role == RoleUser {
			admins := 0
			for _, x := range st.Users {
				if x.Role == RoleAdmin {
					admins++
				}
			}
			if admins == 1 {
				return errStatus(http.StatusConflict, "can't remove the last admin")
			}
		}
		if u.Role != in.Role {
			log.Printf("user %s: role %s -> %s", u.Name, u.Role, in.Role)
		}
		u.Role = in.Role
		return nil
	})
}

func (s *Server) mutate(w http.ResponseWriter, fn func(st *State) error) {
	if err := s.store.Update(fn); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
