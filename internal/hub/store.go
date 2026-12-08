package hub

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Roles.
const (
	RoleUser  = "user"
	RoleAdmin = "admin"
)

type User struct {
	Name         string    `json:"name"`
	Role         string    `json:"role"`
	PasswordHash string    `json:"passwordHash"` // bcrypt
	CreatedAt    time.Time `json:"createdAt"`
}

// Session is one logged-in device of a user.
type Session struct {
	ID        string    `json:"id"`
	User      string    `json:"user"`
	Name      string    `json:"name"`
	TokenHash string    `json:"tokenHash"`
	UserAgent string    `json:"userAgent,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	LastSeen  time.Time `json:"lastSeen,omitempty"`
}

// Subscription is a Web Push subscription of one session.
type Subscription struct {
	ID        string    `json:"id"`
	User      string    `json:"user"`
	SessionID string    `json:"sessionId"`
	Endpoint  string    `json:"endpoint"`
	P256dh    string    `json:"p256dh"`
	Auth      string    `json:"auth"`
	CreatedAt time.Time `json:"createdAt"`
}

type Sender struct {
	ID        string    `json:"id"`
	User      string    `json:"user"`
	Name      string    `json:"name"`
	KeyHash   string    `json:"keyHash"`
	CreatedAt time.Time `json:"createdAt"`
	LastUsed  time.Time `json:"lastUsed,omitempty"`
	Count     int       `json:"count"`
	Revoked   bool      `json:"revoked"`
}

// PendingSender is a one-time registration token waiting to be exchanged.
type PendingSender struct {
	ID        string    `json:"id"`
	User      string    `json:"user"`
	Name      string    `json:"name"`
	TokenHash string    `json:"tokenHash"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// Message is one notification. It is active until ExpiresAt, then archived
// (ArchivedAt set) and deleted archiveKeep later.
type Message struct {
	ID          string    `json:"id"`
	User        string    `json:"user"`
	SenderID    string    `json:"senderId"`
	SenderName  string    `json:"senderName"`
	Title       string    `json:"title,omitempty"`
	Body        string    `json:"body"`
	Description string    `json:"description,omitempty"` // Markdown; shown in the app only
	URL         string    `json:"url,omitempty"`         // optional link; shown in the app only
	CreatedAt   time.Time `json:"createdAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
	ArchivedAt  time.Time `json:"archivedAt,omitempty"`
	Sent        int       `json:"sent"`
	Delivered   int       `json:"delivered"`
}

func (m *Message) archived() bool { return !m.ArchivedAt.IsZero() }

type VAPIDKeys struct {
	Public  string `json:"public"`
	Private string `json:"private"`
}

// State is everything persisted to state.json.
type State struct {
	Version        int              `json:"version"`
	VAPID          VAPIDKeys        `json:"vapid"`
	Users          []*User          `json:"users"`
	Sessions       []*Session       `json:"sessions"`
	Subscriptions  []*Subscription  `json:"subscriptions"`
	Senders        []*Sender        `json:"senders"`
	PendingSenders []*PendingSender `json:"pendingSenders"`
	History        []*Message       `json:"history"`
}

// Store guards State with a mutex and persists it atomically.
type Store struct {
	mu   sync.Mutex
	path string
	s    *State
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	st := &Store{path: filepath.Join(dir, "state.json"), s: &State{Version: 2}}
	b, err := os.ReadFile(st.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, st.s); err != nil {
			return nil, fmt.Errorf("parse %s: %w", st.path, err)
		}
	}
	if st.s.Version < 2 {
		// Before v2 there were no users: devices and their push
		// subscriptions can't be carried over. Senders, pending tokens and
		// history are kept and given to the first user created.
		st.s.Subscriptions = nil
		st.s.Version = 2
	}
	return st, nil
}

// Read runs fn with the lock held. fn must not modify state.
func (st *Store) Read(fn func(s *State)) {
	st.mu.Lock()
	defer st.mu.Unlock()
	fn(st.s)
}

// Update runs fn with the lock held and saves if fn returns nil.
func (st *Store) Update(fn func(s *State) error) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := fn(st.s); err != nil {
		return err
	}
	return st.saveLocked()
}

// saveLocked writes to a temp file, fsyncs and renames, so a crash never
// leaves half-written JSON behind.
func (st *Store) saveLocked() error {
	b, err := json.MarshalIndent(st.s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(st.path, b, 0o600)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// ---- secrets and ids ----

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// NewSecret returns a 256-bit URL-safe random secret.
func NewSecret() string { return base64.RawURLEncoding.EncodeToString(randBytes(32)) }

func newID() string { return hex.EncodeToString(randBytes(8)) }

func HashSecret(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
