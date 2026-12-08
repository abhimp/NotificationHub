package hub

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func init() { bcryptCost = bcrypt.MinCost }

type harness struct {
	t     *testing.T
	srv   *Server
	ts    *httptest.Server
	admin string // admin key (local CLI)
	clock time.Time
}

func newHarness(t *testing.T, mod func(*Config)) *harness {
	t.Helper()
	cfg := &Config{
		Listen: "127.0.0.1:0", DataDir: t.TempDir(), VAPIDSubject: "mailto:test@example.com",
		TokenTTL: 15 * time.Minute, HistoryMax: 3, TrustProxy: true,
		NotifyPerIP: 60, NotifyGlobal: 120, APIPerIP: 1000, LoginPerIP: 1000,
	}
	if mod != nil {
		mod(cfg)
	}
	srv, err := New(cfg, fstest.MapFS{"index.html": {Data: []byte("<html>hub</html>")}}, "test")
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, srv: srv, clock: time.Now()}
	srv.now = func() time.Time { return h.clock }
	h.ts = httptest.NewServer(srv.Handler())
	t.Cleanup(h.ts.Close)
	b, err := os.ReadFile(filepath.Join(cfg.DataDir, adminKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	h.admin = strings.TrimSpace(string(b))
	return h
}

// do sends a request from ip (X-Real-IP) with an optional bearer token.
func (h *harness) do(method, path, token string, body any, ip string) (int, map[string]any) {
	h.t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	req, _ := http.NewRequest(method, h.ts.URL+path, bytes.NewReader(b))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if ip == "" {
		ip = "10.0.0.1"
	}
	req.Header.Set("X-Real-IP", ip)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (h *harness) must(status int, method, path, token string, body any) map[string]any {
	h.t.Helper()
	got, out := h.do(method, path, token, body, "")
	if got != status {
		h.t.Fatalf("%s %s: status %d, want %d (%v)", method, path, got, status, out)
	}
	return out
}

func (h *harness) addUser(name, password, role string) {
	h.t.Helper()
	h.must(200, "POST", "/api/users", h.admin, map[string]string{"username": name, "password": password, "role": role})
}

func (h *harness) login(name, password string) string {
	h.t.Helper()
	return h.must(200, "POST", "/api/login", "", map[string]string{"username": name, "password": password, "device": "test"})["token"].(string)
}

// newSender creates and registers a sender for the logged-in token's user.
func (h *harness) newSender(token, name, u string) string {
	h.t.Helper()
	r := h.must(200, "POST", "/api/senders", token, map[string]string{"name": name})
	return h.must(200, "POST", "/api/register", "", map[string]string{"token": r["token"].(string)})["key"].(string)
}

func TestPublicEndpointsAndNoUsers(t *testing.T) {
	h := newHarness(t, nil)
	h.must(200, "GET", "/api/health", "", nil)
	if v := h.must(200, "GET", "/api/vapid", "", nil); v["publicKey"] == "" {
		t.Fatal("missing VAPID key")
	}
	h.must(401, "GET", "/api/me", "", nil)
	h.must(401, "GET", "/api/me", "nope", nil)
	h.must(404, "GET", "/api/nope", "", nil)
	// Before any user exists, login explains how to create one.
	if out := h.must(503, "POST", "/api/login", "", map[string]string{"username": "a", "password": "x"}); !strings.Contains(out["error"].(string), "user add") {
		t.Fatalf("no-users message: %v", out)
	}
}

func TestUsersAndRoles(t *testing.T) {
	h := newHarness(t, nil)
	// Validation.
	h.must(400, "POST", "/api/users", h.admin, map[string]string{"username": "Bad Name", "password": "longenough"})
	h.must(400, "POST", "/api/users", h.admin, map[string]string{"username": "alice", "password": "short"})
	h.must(400, "POST", "/api/users", h.admin, map[string]string{"username": "alice", "password": "longenough", "role": "root"})

	h.addUser("root", "rootpassword", RoleAdmin)
	h.addUser("alice", "alicepassword", "") // default role: user
	h.must(409, "POST", "/api/users", h.admin, map[string]string{"username": "ALICE", "password": "alicepassword"})

	h.must(401, "POST", "/api/login", "", map[string]string{"username": "alice", "password": "wrong-password"})
	h.must(401, "POST", "/api/login", "", map[string]string{"username": "nobody", "password": "whatever1"})
	root := h.login("root", "rootpassword")
	alice := h.login("Alice", "alicepassword") // usernames are case-insensitive

	me := h.must(200, "GET", "/api/me", alice, nil)
	if me["user"] != "alice" || me["role"] != RoleUser {
		t.Fatalf("me = %v", me)
	}
	// Normal users can't manage users; admins can.
	h.must(403, "GET", "/api/users", alice, nil)
	h.must(403, "POST", "/api/users", alice, map[string]string{"username": "eve", "password": "evepassword"})
	h.must(200, "POST", "/api/users", root, map[string]string{"username": "bob", "password": "bobpassword"})
	users := h.must(200, "GET", "/api/users", root, nil)["users"].([]any)
	if len(users) != 3 {
		t.Fatalf("users = %v", users)
	}

	// The last admin can't be deleted; normal users can.
	h.must(409, "DELETE", "/api/users/root", root, nil)
	h.must(200, "DELETE", "/api/users/bob", root, nil)
	h.must(404, "DELETE", "/api/users/bob", root, nil)
}

func TestPasswordChanges(t *testing.T) {
	h := newHarness(t, nil)
	h.addUser("root", "rootpassword", RoleAdmin)
	h.addUser("alice", "alicepassword", RoleUser)
	phone := h.login("alice", "alicepassword")
	laptop := h.login("alice", "alicepassword")

	// Own password: needs the current one; other devices are logged out.
	h.must(403, "POST", "/api/me/password", phone, map[string]string{"current": "wrong", "new": "newpassword1"})
	h.must(400, "POST", "/api/me/password", phone, map[string]string{"current": "alicepassword", "new": "short"})
	h.must(200, "POST", "/api/me/password", phone, map[string]string{"current": "alicepassword", "new": "newpassword1"})
	h.must(200, "GET", "/api/me", phone, nil)
	h.must(401, "GET", "/api/me", laptop, nil)
	h.must(401, "POST", "/api/login", "", map[string]string{"username": "alice", "password": "alicepassword"})
	h.login("alice", "newpassword1")

	// Admin sets a user's password: all of that user's devices are logged out.
	root := h.login("root", "rootpassword")
	h.must(403, "POST", "/api/users/root/password", phone, map[string]string{"password": "hijacked1"})
	h.must(200, "POST", "/api/users/alice/password", root, map[string]string{"password": "resetpassword"})
	h.must(401, "GET", "/api/me", phone, nil)
	h.login("alice", "resetpassword")

	// Logout ends only this session.
	a1, a2 := h.login("alice", "resetpassword"), h.login("alice", "resetpassword")
	h.must(200, "POST", "/api/logout", a1, nil)
	h.must(401, "GET", "/api/me", a1, nil)
	h.must(200, "GET", "/api/me", a2, nil)
}

func TestIsolationAndAdminAccess(t *testing.T) {
	h := newHarness(t, nil)
	h.addUser("root", "rootpassword", RoleAdmin)
	h.addUser("alice", "alicepassword", RoleUser)
	h.addUser("bob", "bobpassword", RoleUser)
	root, alice, bob := h.login("root", "rootpassword"), h.login("alice", "alicepassword"), h.login("bob", "bobpassword")

	aliceKey := h.newSender(alice, "CI", "https://ci.example.com")
	h.must(200, "POST", "/api/notify", aliceKey, map[string]string{"body": "for alice"})

	// Bob sees none of Alice's data and can't reach it with ?user=.
	if n := len(h.must(200, "GET", "/api/senders", bob, nil)["senders"].([]any)); n != 0 {
		t.Fatalf("bob sees %d senders", n)
	}
	if n := len(h.must(200, "GET", "/api/history", bob, nil)["messages"].([]any)); n != 0 {
		t.Fatalf("bob sees %d messages", n)
	}
	h.must(403, "GET", "/api/history?user=alice", bob, nil)
	h.must(403, "GET", "/api/sessions?user=alice", bob, nil)
	senderID := h.must(200, "GET", "/api/senders", alice, nil)["senders"].([]any)[0].(map[string]any)["id"].(string)
	h.must(404, "POST", "/api/senders/"+senderID+"/revoke", bob, nil)
	h.must(404, "DELETE", "/api/senders/"+senderID, bob, nil)
	var aliceSession string
	h.srv.store.Read(func(st *State) {
		for _, x := range st.Sessions {
			if x.User == "alice" {
				aliceSession = x.ID
			}
		}
	})
	h.must(404, "DELETE", "/api/sessions/"+aliceSession, bob, nil)

	// Alice sees her own.
	msgs := h.must(200, "GET", "/api/history", alice, nil)["messages"].([]any)
	if len(msgs) != 1 || msgs[0].(map[string]any)["body"] != "for alice" {
		t.Fatalf("alice history = %v", msgs)
	}

	// Admins see and manage everything.
	if n := len(h.must(200, "GET", "/api/history?user=alice", root, nil)["messages"].([]any)); n != 1 {
		t.Fatalf("admin sees %d of alice's messages", n)
	}
	if n := len(h.must(200, "GET", "/api/sessions?user=alice", root, nil)["sessions"].([]any)); n != 1 {
		t.Fatalf("admin sees %d of alice's sessions", n)
	}
	h.must(404, "GET", "/api/senders?user=nobody", root, nil)
	h.must(200, "POST", "/api/senders?user=bob", root, map[string]string{"name": "Backup"})
	if n := len(h.must(200, "GET", "/api/senders", bob, nil)["pending"].([]any)); n != 1 {
		t.Fatalf("token created by admin for bob not visible to bob")
	}
	h.must(200, "POST", "/api/senders/"+senderID+"/revoke", root, nil)
	h.must(401, "POST", "/api/notify", aliceKey, map[string]string{"body": "x"})

	// The admin key (local CLI) must say which user it acts on.
	h.must(400, "GET", "/api/senders", h.admin, nil)
	h.must(200, "GET", "/api/senders?user=alice", h.admin, nil)

	// Deleting a user removes their sessions, senders and history.
	h.must(200, "DELETE", "/api/users/alice", root, nil)
	h.must(401, "GET", "/api/me", alice, nil)
	h.srv.store.Read(func(st *State) {
		for _, x := range st.Senders {
			if x.User == "alice" {
				t.Error("alice's sender survived")
			}
		}
		for _, x := range st.History {
			if x.User == "alice" {
				t.Error("alice's history survived")
			}
		}
	})
}

func TestSenderLifecycle(t *testing.T) {
	h := newHarness(t, nil)
	h.addUser("alice", "alicepassword", RoleAdmin)
	alice := h.login("alice", "alicepassword")

	h.must(400, "POST", "/api/senders", alice, map[string]string{"name": " "})
	r := h.must(200, "POST", "/api/senders", alice, map[string]string{"name": "CI"})
	tok := r["token"].(string)
	reg := h.must(200, "POST", "/api/register", "", map[string]string{"token": tok})
	key := reg["key"].(string)
	h.must(401, "POST", "/api/register", "", map[string]string{"token": tok}) // single use

	h.must(400, "POST", "/api/notify", key, map[string]string{"title": "x"})
	h.must(401, "POST", "/api/notify", "", map[string]string{"body": "x"})
	h.must(401, "POST", "/api/notify", "bogus", map[string]string{"body": "x"})
	h.must(401, "GET", "/api/senders", key, nil) // a sender key isn't a login

	// url is optional and taken as sent; it must be an absolute http(s) URL.
	h.must(400, "POST", "/api/notify", key, map[string]string{"body": "x", "url": "javascript:alert(1)"})
	h.must(400, "POST", "/api/notify", key, map[string]string{"body": "x", "url": "/relative"})
	h.must(400, "POST", "/api/notify", key, map[string]string{"body": "x", "description": strings.Repeat("d", maxDescRunes+1)})
	h.must(200, "POST", "/api/notify", key, map[string]string{"title": "Build", "body": "ok", "url": "https://other.example.com/runs/1",
		"description": "## Result\n**passed**"})
	h.must(200, "POST", "/api/notify", key, map[string]string{"body": strings.Repeat("a", 900)})
	hist := h.must(200, "GET", "/api/history", alice, nil)["messages"].([]any)
	newest, oldest := hist[0].(map[string]any), hist[1].(map[string]any)
	if _, has := newest["url"]; has {
		t.Errorf("notification without url got one: %v", newest["url"])
	}
	if n := len([]rune(newest["body"].(string))); n != maxBodyRunes {
		t.Errorf("body runes %d", n)
	}
	if oldest["url"] != "https://other.example.com/runs/1" || oldest["description"] != "## Result\n**passed**" {
		t.Errorf("oldest = %v", oldest)
	}
	// History is capped per user (HistoryMax=3).
	for i := 0; i < 3; i++ {
		h.must(200, "POST", "/api/notify", key, map[string]string{"body": "x"})
	}
	if n := len(h.must(200, "GET", "/api/history", alice, nil)["messages"].([]any)); n != 3 {
		t.Errorf("history not capped: %d", n)
	}
	// Expired registration tokens are rejected.
	r = h.must(200, "POST", "/api/senders", alice, map[string]string{"name": "Late"})
	h.clock = h.clock.Add(16 * time.Minute)
	h.must(401, "POST", "/api/register", "", map[string]string{"token": r["token"].(string)})
}

func TestLoginRateLimit(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.LoginPerIP = 3 })
	h.addUser("alice", "alicepassword", RoleUser)
	for i := 0; i < 3; i++ {
		if st, _ := h.do("POST", "/api/login", "", map[string]string{"username": "alice", "password": "wrong-pw"}, "10.1.1.1"); st != 401 {
			t.Fatalf("attempt %d: %d", i, st)
		}
	}
	if st, _ := h.do("POST", "/api/login", "", map[string]string{"username": "alice", "password": "alicepassword"}, "10.1.1.1"); st != 429 {
		t.Fatalf("4th attempt from one IP: %d, want 429", st)
	}
	// The per-username limit also stops guessing from many IPs.
	if st, _ := h.do("POST", "/api/login", "", map[string]string{"username": "alice", "password": "alicepassword"}, "10.2.2.2"); st != 429 {
		t.Fatalf("same username from another IP: %d, want 429", st)
	}
	h.clock = h.clock.Add(61 * time.Second)
	if st, _ := h.do("POST", "/api/login", "", map[string]string{"username": "alice", "password": "alicepassword"}, "10.2.2.2"); st != 200 {
		t.Fatalf("after window: %d", st)
	}
}

func TestNotifyRateLimits(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.NotifyPerIP = 3; c.NotifyGlobal = 5 })
	h.addUser("alice", "alicepassword", RoleUser)
	key := h.newSender(h.login("alice", "alicepassword"), "CI", "https://ci.example.com")
	send := func(ip string, body any) int {
		st, _ := h.do("POST", "/api/notify", key, body, ip)
		return st
	}
	ok := map[string]string{"body": "x"}
	for i := 0; i < 3; i++ {
		if st := send("10.0.0.1", ok); st != 200 {
			t.Fatalf("send %d: %d", i, st)
		}
	}
	if st := send("10.0.0.1", ok); st != 429 {
		t.Fatalf("4th send from one IP: %d", st)
	}
	if st := send("10.0.0.2", map[string]string{"title": "no body"}); st != 400 {
		t.Fatalf("bad request: %d", st)
	}
	send("10.0.0.3", ok)
	send("10.0.0.4", ok)
	if st := send("10.0.0.5", ok); st != 429 {
		t.Fatalf("over hub-wide cap: %d", st)
	}
}

func TestStateSurvivesRestartWithoutPlaintextSecrets(t *testing.T) {
	h := newHarness(t, nil)
	h.addUser("alice", "alicepassword", RoleUser)
	tok := h.login("alice", "alicepassword")
	key := h.newSender(tok, "CI", "https://ci.example.com")
	srv2, err := New(h.srv.cfg, fstest.MapFS{}, "test")
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	h.ts = ts2
	h.must(200, "GET", "/api/me", tok, nil)
	h.must(200, "POST", "/api/notify", key, map[string]string{"body": "after restart"})
	b, _ := os.ReadFile(filepath.Join(h.srv.cfg.DataDir, "state.json"))
	for _, secret := range []string{key, tok, "alicepassword", h.admin} {
		if bytes.Contains(b, []byte(secret)) {
			t.Fatalf("plaintext secret in state.json: %q", secret[:6])
		}
	}
}

func TestOldStateAdoptedByFirstUser(t *testing.T) {
	dir := t.TempDir()
	old := `{"version":1,"senders":[{"id":"s1","name":"Old","url":"https://o.example","keyHash":"` + HashSecret("oldkey") + `"}],
	         "subscriptions":[{"id":"x","deviceId":"d","endpoint":"https://push.example/1","p256dh":"a","auth":"b"}],
	         "history":[{"id":"m1","senderName":"Old","body":"hi"}]}`
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *Config) { c.DataDir = dir })
	h.addUser("root", "rootpassword", RoleAdmin)
	root := h.login("root", "rootpassword")
	if n := len(h.must(200, "GET", "/api/history", root, nil)["messages"].([]any)); n != 1 {
		t.Fatalf("old history not adopted: %d", n)
	}
	h.must(200, "POST", "/api/notify", "oldkey", map[string]string{"body": "still works"})
	h.srv.store.Read(func(st *State) {
		if len(st.Subscriptions) != 0 {
			t.Error("pre-user subscriptions should be dropped")
		}
	})
}

func TestResetAdminKey(t *testing.T) {
	h := newHarness(t, nil)
	newKey, err := ResetAdminKey(h.srv.cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	h.must(401, "GET", "/api/users", h.admin, nil)
	h.must(200, "GET", "/api/users", newKey, nil)
}

// fakePushService records requests and answers with a configurable status.
type fakePushService struct {
	mu     sync.Mutex
	hits   map[string]int
	status map[string]int
	auths  []string
}

func (f *fakePushService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits[r.URL.Path]++
	f.auths = append(f.auths, r.Header.Get("Authorization"))
	if r.Header.Get("Content-Encoding") != "aes128gcm" {
		w.WriteHeader(400)
		return
	}
	st := f.status[r.URL.Path]
	if st == 0 {
		st = 201
	}
	w.WriteHeader(st)
}

func fakeSubscription(t *testing.T, endpoint string) map[string]any {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, 16)
	rand.Read(auth)
	return map[string]any{"subscription": map[string]any{
		"endpoint": endpoint,
		"keys": map[string]string{
			"p256dh": base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()),
			"auth":   base64.RawURLEncoding.EncodeToString(auth),
		},
	}}
}

func TestPushGoesOnlyToTheSendersUser(t *testing.T) {
	h := newHarness(t, nil)
	fake := &fakePushService{hits: map[string]int{}, status: map[string]int{"/alice-gone": 410}}
	push := httptest.NewTLSServer(fake)
	defer push.Close()
	h.srv.pusher.client = push.Client()

	h.addUser("alice", "alicepassword", RoleUser)
	h.addUser("bob", "bobpassword", RoleUser)
	alicePhone, aliceLaptop, bob := h.login("alice", "alicepassword"), h.login("alice", "alicepassword"), h.login("bob", "bobpassword")

	h.must(200, "POST", "/api/subscribe", alicePhone, fakeSubscription(t, push.URL+"/alice-phone"))
	h.must(200, "POST", "/api/subscribe", aliceLaptop, fakeSubscription(t, push.URL+"/alice-gone"))
	h.must(200, "POST", "/api/subscribe", bob, fakeSubscription(t, push.URL+"/bob"))
	h.must(400, "POST", "/api/subscribe", bob, fakeSubscription(t, "http://insecure.example/x"))
	h.must(400, "POST", "/api/subscribe", h.admin, fakeSubscription(t, push.URL+"/cli"))

	key := h.newSender(alicePhone, "CI", "https://ci.example.com")
	r := h.must(200, "POST", "/api/notify", key, map[string]string{"title": "T", "body": "hello"})
	if r["sent"] != 2.0 || r["delivered"] != 1.0 {
		t.Fatalf("first send = %v", r)
	}
	r = h.must(200, "POST", "/api/notify", key, map[string]string{"body": "again"})
	if r["sent"] != 1.0 || r["delivered"] != 1.0 {
		t.Fatalf("second send (gone subscription removed) = %v", r)
	}
	if fake.hits["/bob"] != 0 {
		t.Fatal("bob received alice's notification")
	}
	for _, a := range fake.auths {
		if !strings.HasPrefix(a, "vapid t=") {
			t.Fatalf("missing VAPID auth: %q", a)
		}
	}
	// Bob's test push reaches only bob.
	if r := h.must(200, "POST", "/api/test", bob, nil); r["delivered"] != 1.0 || fake.hits["/bob"] != 1 {
		t.Fatalf("bob test push = %v, hits %v", r, fake.hits)
	}
	// Logging out removes that device's subscription.
	h.must(200, "POST", "/api/logout", alicePhone, nil)
	if r := h.must(200, "POST", "/api/notify", key, map[string]string{"body": "after logout"}); r["sent"] != 0.0 {
		t.Fatalf("after logout = %v", r)
	}
}

func TestEncodePayloadFits(t *testing.T) {
	p := pushPayload{ID: "x", Title: strings.Repeat("標", 200), Body: strings.Repeat("😀", maxBodyRunes)}
	if b := encodePayload(p); len(b) > maxPayload {
		t.Fatalf("payload %d bytes > %d", len(b), maxPayload)
	}
}

func TestConfigDefaults(t *testing.T) {
	c, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:7865" || c.LoginPerIP != 10 {
		t.Fatalf("defaults: %+v", c)
	}
	// Keys from older versions are ignored, not rejected.
	f := filepath.Join(t.TempDir(), "env")
	os.WriteFile(f, []byte("RECEIVER_AUTH=cloudflare\nPROXY_SECRET=x\nAUTH=false\n"), 0o600)
	if _, err := LoadConfig(f); err != nil {
		t.Fatalf("old keys: %v", err)
	}
}

func TestTimersArchiveAndDelete(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.HistoryMax = 100 })
	h.addUser("alice", "alicepassword", RoleUser)
	h.addUser("bob", "bobpassword", RoleUser)
	alice, bob := h.login("alice", "alicepassword"), h.login("bob", "bobpassword")
	key := h.newSender(alice, "CI", "")

	for _, bad := range []string{"0m", "30s", "91d", "soon", "-1h"} {
		h.must(400, "POST", "/api/notify", key, map[string]string{"body": "x", "expires_in": bad})
	}
	def := h.must(200, "POST", "/api/notify", key, map[string]string{"body": "default timer"})
	short := h.must(200, "POST", "/api/notify", key, map[string]string{"body": "short", "expires_in": "90m"})
	long := h.must(200, "POST", "/api/notify", key, map[string]string{"body": "long", "expires_in": "10d"})
	parse := func(v any) time.Time { tm, _ := time.Parse(time.RFC3339Nano, v.(string)); return tm }
	if d := parse(def["expiresAt"]).Sub(h.clock); d != defaultTTL {
		t.Fatalf("default ttl = %v", d)
	}
	if d := parse(short["expiresAt"]).Sub(h.clock); d != 90*time.Minute {
		t.Fatalf("90m ttl = %v", d)
	}
	count := func(tok, state string) int {
		return len(h.must(200, "GET", "/api/history?state="+state, tok, nil)["messages"].([]any))
	}
	h.must(400, "GET", "/api/history?state=bogus", alice, nil)

	// 2h later: the 90m one is archived.
	h.clock = h.clock.Add(2 * time.Hour)
	h.srv.sweep(h.clock)
	if a, ar := count(alice, "active"), count(alice, "archived"); a != 2 || ar != 1 {
		t.Fatalf("after 2h: active %d archived %d", a, ar)
	}
	// 3 days later: the default one too; the 10d one stays active.
	h.clock = h.clock.Add(3 * 24 * time.Hour)
	h.srv.sweep(h.clock)
	if a, ar := count(alice, "active"), count(alice, "archived"); a != 1 || ar != 2 {
		t.Fatalf("after 3d: active %d archived %d", a, ar)
	}
	// Archived ones are deleted 30 days after archiving.
	h.clock = h.clock.Add(30 * 24 * time.Hour)
	h.srv.sweep(h.clock)
	if a, ar := count(alice, "active"), count(alice, "archived"); a != 0 || ar != 1 {
		t.Fatalf("after 30 more days: active %d archived %d", a, ar)
	}
	h.must(404, "GET", "/api/messages/"+short["id"].(string), alice, nil)

	// Manual archive and delete; other users can't touch them.
	id := long["id"].(string)
	m := h.must(200, "GET", "/api/messages/"+id, alice, nil)
	if m["body"] != "long" {
		t.Fatalf("get message = %v", m)
	}
	h.must(404, "GET", "/api/messages/"+id, bob, nil)
	h.must(404, "POST", "/api/messages/"+id+"/archive", bob, nil)
	h.must(404, "DELETE", "/api/messages/"+id, bob, nil)
	fresh := h.must(200, "POST", "/api/notify", key, map[string]string{"body": "fresh"})["id"].(string)
	h.must(200, "POST", "/api/messages/"+fresh+"/archive", alice, nil)
	if count(alice, "active") != 0 {
		t.Fatal("manually archived message still active")
	}
	h.must(200, "DELETE", "/api/messages/"+fresh, alice, nil)
	h.must(404, "GET", "/api/messages/"+fresh, alice, nil)
	// Clearing one view leaves the other.
	h.must(200, "POST", "/api/notify", key, map[string]string{"body": "active one"})
	h.must(200, "DELETE", "/api/history?state=archived", alice, nil)
	if count(alice, "archived") != 0 || count(alice, "active") != 1 {
		t.Fatal("clear archived")
	}
}

// mcp sends one JSON-RPC message to /mcp.
func (h *harness) mcp(key string, body string, hdr map[string]string) (int, map[string]any) {
	h.t.Helper()
	req, _ := http.NewRequest("POST", h.ts.URL+"/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestMCP(t *testing.T) {
	h := newHarness(t, nil)
	h.addUser("alice", "alicepassword", RoleUser)
	alice := h.login("alice", "alicepassword")
	key := h.newSender(alice, "Agent", "")

	// Auth: the sender key, as a bearer token.
	if st, _ := h.mcp("", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil); st != 401 {
		t.Fatalf("no key: %d", st)
	}
	if st, _ := h.mcp(alice, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil); st != 401 {
		t.Fatalf("a login token isn't a sender key: %d", st)
	}
	if st, _ := h.mcp(key, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, map[string]string{"Origin": "https://evil.example"}); st != 403 {
		t.Fatalf("foreign origin: %d", st)
	}
	req, _ := http.NewRequest("GET", h.ts.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 405 {
		t.Fatalf("GET /mcp: %d", resp.StatusCode)
	}

	// Handshake.
	st, out := h.mcp(key, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`, nil)
	res := out["result"].(map[string]any)
	if st != 200 || res["protocolVersion"] != "2025-06-18" || res["capabilities"].(map[string]any)["tools"] == nil {
		t.Fatalf("initialize: %d %v", st, out)
	}
	_, out = h.mcp(key, `{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"1999-01-01"}}`, nil)
	if v := out["result"].(map[string]any)["protocolVersion"]; v != mcpVersions[0] || out["id"] != "a" {
		t.Fatalf("unknown version answered with %v (id %v)", v, out["id"])
	}
	if st, _ := h.mcp(key, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil); st != 202 {
		t.Fatalf("notification: %d", st)
	}
	_, out = h.mcp(key, `{"jsonrpc":"2.0","id":2,"method":"ping"}`, nil)
	if r, ok := out["result"].(map[string]any); !ok || len(r) != 0 {
		t.Fatalf("ping: %v", out)
	}

	// tools/list
	_, out = h.mcp(key, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, nil)
	tools := out["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 1 || tools[0].(map[string]any)["name"] != "send_notification" {
		t.Fatalf("tools/list: %v", out)
	}

	// tools/call
	_, out = h.mcp(key, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"send_notification","arguments":{
		"title":"Deploy","body":"v2 is live","description":"**Changes**\n- faster","url":"https://example.com/release","expires_in":"12h"}}}`, nil)
	res = out["result"].(map[string]any)
	if res["isError"] != false || res["structuredContent"].(map[string]any)["id"] == nil {
		t.Fatalf("tools/call: %v", out)
	}
	msgs := h.must(200, "GET", "/api/history", alice, nil)["messages"].([]any)
	m := msgs[0].(map[string]any)
	if m["senderName"] != "Agent" || m["body"] != "v2 is live" || m["url"] != "https://example.com/release" || m["description"] != "**Changes**\n- faster" {
		t.Fatalf("stored message = %v", m)
	}
	// Tool errors come back as isError results; protocol errors as JSON-RPC errors.
	_, out = h.mcp(key, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"send_notification","arguments":{"title":"no body"}}}`, nil)
	if out["result"].(map[string]any)["isError"] != true {
		t.Fatalf("missing body: %v", out)
	}
	_, out = h.mcp(key, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"send_notification","arguments":{"body":"x","priority":"high"}}}`, nil)
	if out["result"].(map[string]any)["isError"] != true {
		t.Fatalf("unknown argument: %v", out)
	}
	_, out = h.mcp(key, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"delete_everything","arguments":{}}}`, nil)
	if out["error"].(map[string]any)["code"] != float64(rpcInvalidParams) {
		t.Fatalf("unknown tool: %v", out)
	}
	_, out = h.mcp(key, `{"jsonrpc":"2.0","id":8,"method":"resources/list"}`, nil)
	if out["error"].(map[string]any)["code"] != float64(rpcMethodNotFound) {
		t.Fatalf("unknown method: %v", out)
	}
	_, out = h.mcp(key, `{not json`, nil)
	if out["error"].(map[string]any)["code"] != float64(rpcParseError) {
		t.Fatalf("parse error: %v", out)
	}
	_, out = h.mcp(key, `[{"jsonrpc":"2.0","id":9,"method":"ping"}]`, nil)
	if out["error"].(map[string]any)["code"] != float64(rpcInvalidRequest) {
		t.Fatalf("batch: %v", out)
	}
	// A revoked sender loses MCP access too.
	id := h.must(200, "GET", "/api/senders", alice, nil)["senders"].([]any)[0].(map[string]any)["id"].(string)
	h.must(200, "POST", "/api/senders/"+id+"/revoke", alice, nil)
	if st, _ := h.mcp(key, `{"jsonrpc":"2.0","id":10,"method":"ping"}`, nil); st != 401 {
		t.Fatalf("revoked: %d", st)
	}
}

func TestVersionedAssets(t *testing.T) {
	static := fstest.MapFS{
		"index.html": {Data: []byte(`<link href="/style.css"><script src="/app.js"></script><meta content="/sw.js">`)},
		"app.js":     {Data: []byte("console.log(1)")},
		"style.css":  {Data: []byte("body{}")},
		"sw.js":      {Data: []byte("// sw")},
	}
	h := newHarness(t, nil)
	srv, err := New(h.srv.cfg, static, "test")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	get := func(path string) (*http.Response, string) {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b := new(bytes.Buffer)
		b.ReadFrom(resp.Body)
		return resp, b.String()
	}
	resp, page := get("/")
	if resp.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("page cache-control: %q", resp.Header.Get("Cache-Control"))
	}
	sum := sha256.Sum256([]byte("console.log(1)"))
	appURL := "/app.js?v=" + hex.EncodeToString(sum[:])[:12]
	for _, want := range []string{`"` + appURL + `"`, `"/style.css?v=`, `"/sw.js?v=`} {
		if !strings.Contains(page, want) {
			t.Fatalf("page lacks %s: %s", want, page)
		}
	}
	// The current version is cacheable forever; anything else must revalidate.
	if r, body := get(appURL); !strings.Contains(r.Header.Get("Cache-Control"), "immutable") || body != "console.log(1)" {
		t.Fatalf("versioned asset: %q %q", r.Header.Get("Cache-Control"), body)
	}
	if r, _ := get("/app.js?v=old"); r.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("stale version cache-control: %q", r.Header.Get("Cache-Control"))
	}
	if r, _ := get("/app.js"); r.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("unversioned cache-control: %q", r.Header.Get("Cache-Control"))
	}
	if r, _ := get("/sw.js"); r.Header.Get("Service-Worker-Allowed") != "/" {
		t.Fatal("sw.js missing Service-Worker-Allowed")
	}
}
