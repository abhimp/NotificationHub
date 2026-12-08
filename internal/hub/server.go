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
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const (
	maxBodyRunes   = 500
	maxTitleRunes  = 100
	maxNameRunes   = 60
	maxURLBytes    = 512
	maxSubsPerSess = 10
	minPassword    = 8
	maxPassword    = 72 // bcrypt limit, in bytes
	adminKeyFile   = "admin-key.txt"
	adminHashFile  = "admin-key.sha256"
	requestMaxBody = 16 << 10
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
	user("POST /api/test", s.handleTest)

	// Admins only.
	admin := func(pattern string, h func(http.ResponseWriter, *http.Request, actor)) {
		mux.HandleFunc(pattern, s.auth(h, true))
	}
	admin("GET /api/users", s.handleListUsers)
	admin("POST /api/users", s.handleCreateUser)
	admin("DELETE /api/users/{name}", s.handleDeleteUser)
	admin("POST /api/users/{name}/password", s.handleSetUserPassword)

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
		sender = &Sender{ID: newID(), User: found.User, Name: found.Name, URL: found.URL, KeyHash: HashSecret(key), CreatedAt: now}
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

func (s *Server) handleNotify(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, s.limNotify, "") {
		return
	}
	var sender Sender
	ok := false
	if tok := bearer(r); tok != "" {
		hash := HashSecret(tok)
		s.store.Read(func(st *State) {
			for _, x := range st.Senders {
				if x.KeyHash == hash && !x.Revoked && findUser(st, x.User) != nil {
					sender, ok = *x, true
					break
				}
			}
		})
	}
	if !ok {
		writeErr(w, http.StatusUnauthorized, "invalid, revoked or missing sender key")
		return
	}
	var in struct {
		Title string `json:"title"`
		Body  string `json:"body"`
		URL   string `json:"url"`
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
	// Links may only point at the sender's own origin.
	target := sender.URL
	if in.URL != "" {
		base, err1 := url.Parse(sender.URL)
		u, err2 := parseWebURL(in.URL)
		if err1 == nil && err2 == nil && sameOrigin(u, base) {
			target = u.String()
		}
	}
	// Hub-wide cap, checked last so rejected requests don't use it up.
	if !s.limGlobal.allow("*", s.now()) {
		w.Header().Set("Retry-After", "60")
		writeErr(w, http.StatusTooManyRequests, "hub-wide notification limit reached")
		return
	}
	msg, err := s.deliver(r.Context(), sender.User, sender.ID, sender.Name,
		truncRunes(strings.TrimSpace(in.Title), maxTitleRunes), truncRunes(body, maxBodyRunes), target)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": msg.ID, "sent": msg.Sent, "delivered": msg.Delivered})
}

// deliver pushes a message to every subscription of user and records it in
// that user's history.
func (s *Server) deliver(ctx context.Context, user, senderID, senderName, title, body, target string) (*Message, error) {
	msg := &Message{ID: newID(), User: user, SenderID: senderID, SenderName: senderName, Title: title,
		Body: body, URL: target, CreatedAt: s.now()}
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
	full := senderName
	if title != "" {
		full += " · " + title
	}
	payload := encodePayload(pushPayload{ID: msg.ID, Title: full, Body: body, URL: target, TS: msg.CreatedAt.UnixMilli()})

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
			if x.ID == senderID {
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
	return msg, err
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
	senders := []senderView{}
	pending := []pendingView{}
	now := s.now()
	s.store.Read(func(st *State) {
		for _, x := range st.Senders {
			if x.User == user {
				senders = append(senders, senderView{x.ID, x.Name, x.URL, x.CreatedAt, x.LastUsed, x.Count, x.Revoked})
			}
		}
		for _, p := range st.PendingSenders {
			if p.User == user && now.Before(p.ExpiresAt) {
				pending = append(pending, pendingView{p.ID, p.Name, p.URL, p.ExpiresAt})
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
	p := &PendingSender{ID: newID(), User: user, Name: name, URL: u.String(), TokenHash: HashSecret(token),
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
	writeJSON(w, http.StatusOK, map[string]any{"id": p.ID, "user": user, "name": p.Name, "url": p.URL, "token": token, "expiresAt": p.ExpiresAt})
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

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request, a actor) {
	user, err := s.target(r, a)
	if err != nil {
		writeError(w, err)
		return
	}
	msgs := []Message{}
	s.store.Read(func(st *State) {
		for i := len(st.History) - 1; i >= 0; i-- {
			if st.History[i].User == user {
				msgs = append(msgs, *st.History[i])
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
	s.mutate(w, func(st *State) error {
		var keep []*Message
		for _, m := range st.History {
			if m.User != user {
				keep = append(keep, m)
			}
		}
		st.History = keep
		return nil
	})
}

func (s *Server) handleTest(w http.ResponseWriter, r *http.Request, a actor) {
	user, err := s.target(r, a)
	if err != nil {
		writeError(w, err)
		return
	}
	msg, err := s.deliver(r.Context(), user, "", "Notify Hub", "Test", "Test notification for "+user+".", "/")
	if err != nil {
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

func (s *Server) mutate(w http.ResponseWriter, fn func(st *State) error) {
	if err := s.store.Update(fn); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
