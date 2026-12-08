package hub

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

type harness struct {
	t     *testing.T
	srv   *Server
	ts    *httptest.Server
	admin string
	clock time.Time
}

func newHarness(t *testing.T, mod func(*Config)) *harness {
	t.Helper()
	cfg := &Config{
		Listen: "127.0.0.1:0", SenderAuth: "key", ReceiverAuth: "token", DataDir: t.TempDir(), VAPIDSubject: "mailto:test@example.com",
		PairTTL: 10 * time.Minute, TokenTTL: 15 * time.Minute, HistoryMax: 3, MaxPending: 20, TrustProxy: true,
		NotifyPerIP: 60, NotifyGlobal: 120, APIPerIP: 300,
	}
	if mod != nil {
		mod(cfg)
	}
	static := fstest.MapFS{"index.html": {Data: []byte("<html>hub</html>")}}
	srv, err := New(cfg, static, "test")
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

// do sends a request; ip sets X-Real-IP so rate-limit tests are isolated.
func (h *harness) do(method, path, token string, body any, ip string) (int, map[string]any) {
	h.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, h.ts.URL+path, rd)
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

// doHeaders is like do but with extra request headers.
func (h *harness) doHeaders(method, path string, hdr map[string]string, body any) (int, map[string]any) {
	h.t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	req, _ := http.NewRequest(method, h.ts.URL+path, bytes.NewReader(b))
	req.Header.Set("X-Real-IP", "10.0.0.1")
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

func (h *harness) must(status int, method, path, token string, body any) map[string]any {
	h.t.Helper()
	got, out := h.do(method, path, token, body, "")
	if got != status {
		h.t.Fatalf("%s %s: status %d, want %d (%v)", method, path, got, status, out)
	}
	return out
}

func (h *harness) newSender(name, u string) string {
	h.t.Helper()
	r := h.must(200, "POST", "/api/admin/senders", h.admin, map[string]string{"name": name, "url": u})
	reg := h.must(200, "POST", "/api/register", "", map[string]string{"token": r["token"].(string)})
	return reg["key"].(string)
}

func TestPublicEndpoints(t *testing.T) {
	h := newHarness(t, nil)
	h.must(200, "GET", "/api/health", "", nil)
	if v := h.must(200, "GET", "/api/vapid", "", nil); v["publicKey"] == "" {
		t.Fatal("missing VAPID key")
	}
	h.must(401, "GET", "/api/admin/me", "", nil)
	h.must(401, "GET", "/api/admin/me", "nope", nil)
	h.must(404, "GET", "/api/nope", "", nil)
	if me := h.must(200, "GET", "/api/admin/me", h.admin, nil); me["admin"] != true {
		t.Fatalf("me = %v", me)
	}
}

func TestSenderLifecycle(t *testing.T) {
	h := newHarness(t, nil)
	h.must(400, "POST", "/api/admin/senders", h.admin, map[string]string{"name": "CI", "url": "javascript:alert(1)"})
	r := h.must(200, "POST", "/api/admin/senders", h.admin, map[string]string{"name": "CI", "url": "https://ci.example.com"})
	tok := r["token"].(string)

	reg := h.must(200, "POST", "/api/register", "", map[string]string{"token": tok})
	key := reg["key"].(string)
	h.must(401, "POST", "/api/register", "", map[string]string{"token": tok}) // single use

	h.must(400, "POST", "/api/notify", key, map[string]string{"title": "x"})
	h.must(401, "POST", "/api/notify", "bogus", map[string]string{"body": "x"})
	// A sender key can't use the admin API.
	h.must(401, "GET", "/api/admin/senders", key, nil)

	h.must(200, "POST", "/api/notify", key, map[string]string{"title": "Build", "body": "ok", "url": "https://ci.example.com/runs/1"})
	h.must(200, "POST", "/api/notify", key, map[string]string{"body": strings.Repeat("a", 900), "url": "https://evil.example.com/"})

	hist := h.must(200, "GET", "/api/admin/history", h.admin, nil)["messages"].([]any)
	if len(hist) != 2 {
		t.Fatalf("history len %d", len(hist))
	}
	newest, oldest := hist[0].(map[string]any), hist[1].(map[string]any)
	if newest["url"] != "https://ci.example.com" {
		t.Errorf("cross-origin url not replaced: %v", newest["url"])
	}
	if n := len([]rune(newest["body"].(string))); n != maxBodyRunes {
		t.Errorf("body runes %d", n)
	}
	if oldest["url"] != "https://ci.example.com/runs/1" || oldest["title"] != "Build" {
		t.Errorf("oldest = %v", oldest)
	}

	// History is capped at HistoryMax (3).
	for i := 0; i < 3; i++ {
		h.must(200, "POST", "/api/notify", key, map[string]string{"body": "x"})
	}
	if n := len(h.must(200, "GET", "/api/admin/history", h.admin, nil)["messages"].([]any)); n != 3 {
		t.Errorf("history not capped: %d", n)
	}

	id := reg["senderId"].(string)
	h.must(200, "POST", "/api/admin/senders/"+id+"/revoke", h.admin, nil)
	h.must(401, "POST", "/api/notify", key, map[string]string{"body": "x"})
	h.must(200, "DELETE", "/api/admin/senders/"+id, h.admin, nil)
	h.must(404, "DELETE", "/api/admin/senders/"+id, h.admin, nil)

	// Expired registration tokens are rejected.
	r = h.must(200, "POST", "/api/admin/senders", h.admin, map[string]string{"name": "Late", "url": "https://x.example"})
	h.clock = h.clock.Add(16 * time.Minute)
	h.must(401, "POST", "/api/register", "", map[string]string{"token": r["token"].(string)})
}

func TestPairingWithApproval(t *testing.T) {
	h := newHarness(t, nil)
	r := h.must(200, "POST", "/api/pair/request", "", map[string]string{"name": "Phone"})
	if r["status"] != "pending" || len(r["code"].(string)) != 6 {
		t.Fatalf("pair request = %v", r)
	}
	id, poll, code := r["id"].(string), r["poll"].(string), r["code"].(string)

	if s := h.must(200, "POST", "/api/pair/status", "", map[string]string{"id": id, "poll": poll}); s["status"] != "pending" {
		t.Fatalf("status = %v", s)
	}
	// Wrong poll secret looks like an unknown request.
	if s := h.must(200, "POST", "/api/pair/status", "", map[string]string{"id": id, "poll": "x"}); s["status"] != "expired" {
		t.Fatalf("status = %v", s)
	}
	devs := h.must(200, "GET", "/api/admin/devices", h.admin, nil)
	if n := len(devs["pairRequests"].([]any)); n != 1 {
		t.Fatalf("pairRequests = %d", n)
	}

	h.must(404, "POST", "/api/admin/pair/approve", h.admin, map[string]string{"code": "ZZZZZZ"})
	h.must(200, "POST", "/api/admin/pair/approve", h.admin, map[string]string{"code": strings.ToLower(code)})

	s := h.must(200, "POST", "/api/pair/status", "", map[string]string{"id": id, "poll": poll})
	tok, _ := s["token"].(string)
	if s["status"] != "approved" || tok == "" {
		t.Fatalf("status = %v", s)
	}
	// Token is handed out only once.
	if s := h.must(200, "POST", "/api/pair/status", "", map[string]string{"id": id, "poll": poll}); s["status"] != "expired" {
		t.Fatalf("second status = %v", s)
	}

	me := h.must(200, "GET", "/api/admin/me", tok, nil)
	dev := me["device"].(map[string]any)
	if me["admin"] != false || dev["name"] != "Phone" {
		t.Fatalf("me = %v", me)
	}
	// A device can manage the hub, including approving others.
	r2 := h.must(200, "POST", "/api/pair/request", "", nil)
	h.must(200, "POST", "/api/admin/pair/approve", tok, map[string]string{"id": r2["id"].(string)})

	h.must(200, "POST", "/api/admin/devices/"+dev["id"].(string)+"/revoke", h.admin, nil)
	h.must(401, "GET", "/api/admin/me", tok, nil)

	// Codes expire.
	r3 := h.must(200, "POST", "/api/pair/request", "", nil)
	h.clock = h.clock.Add(11 * time.Minute)
	if s := h.must(200, "POST", "/api/pair/status", "", map[string]string{"id": r3["id"].(string), "poll": r3["poll"].(string)}); s["status"] != "expired" {
		t.Fatalf("status = %v", s)
	}
}

func TestNoAuthMode(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.SenderAuth, c.ReceiverAuth = "none", "none" })
	me := h.must(200, "GET", "/api/admin/me", "", nil)
	if me["receiverAuth"] != "none" || me["senderAuth"] != "none" {
		t.Fatalf("me = %v", me)
	}
	h.must(200, "GET", "/api/admin/senders", "", nil)
	h.must(200, "POST", "/api/notify", "", map[string]string{"sender": "cron", "title": "T", "body": "hi", "url": "https://anywhere.example/x"})
	h.must(200, "POST", "/api/notify", "", map[string]string{"body": "no sender", "url": "ftp://bad"})
	h.must(400, "POST", "/api/notify", "", map[string]string{"sender": "cron"})
	msgs := h.must(200, "GET", "/api/admin/history", "", nil)["messages"].([]any)
	m0, m1 := msgs[0].(map[string]any), msgs[1].(map[string]any)
	if m0["senderName"] != "Notify Hub" || m0["url"] != "/" {
		t.Errorf("default sender/url: %v", m0)
	}
	if m1["senderName"] != "cron" || m1["url"] != "https://anywhere.example/x" {
		t.Errorf("open send: %v", m1)
	}
	// A registered sender's key still applies its name and origin rule.
	key := h.newSender("CI", "https://ci.example.com")
	h.must(200, "POST", "/api/notify", key, map[string]string{"body": "x", "url": "https://evil.example/"})
	m := h.must(200, "GET", "/api/admin/history", "", nil)["messages"].([]any)[0].(map[string]any)
	if m["senderName"] != "CI" || m["url"] != "https://ci.example.com" {
		t.Errorf("keyed send in open mode: %v", m)
	}
}

func TestMTLSReceivers(t *testing.T) {
	const secret = "proxy-secret-0123456789"
	h := newHarness(t, func(c *Config) { c.ReceiverAuth, c.ProxySecret, c.CertValidity = "mtls", secret, 730*24*time.Hour })

	// Pairing is off in mtls mode.
	h.must(404, "POST", "/api/pair/request", "", nil)
	// No certificate headers: refused.
	h.must(403, "GET", "/api/admin/me", "", nil)
	// The admin key (local CLI) still works and can issue certificates.
	h.must(400, "POST", "/api/admin/certs", h.admin, map[string]string{"name": " "})
	r := h.must(200, "POST", "/api/admin/certs", h.admin, map[string]string{"name": "iPhone"})
	fp := r["fingerprint"].(string)

	// The .p12 opens with the returned password and holds a client-auth
	// certificate signed by the hub CA whose fingerprint matches.
	raw, err := base64.StdEncoding.DecodeString(r["p12"].(string))
	if err != nil {
		t.Fatal(err)
	}
	key, cert, chain, err := pkcs12.DecodeChain(raw, r["password"].(string))
	if err != nil || key == nil {
		t.Fatalf("decode p12: %v", err)
	}
	if Fingerprint(cert.Raw) != fp {
		t.Fatalf("fingerprint mismatch")
	}
	pool := x509.NewCertPool()
	caPEM, err := os.ReadFile(CACertPath(h.srv.cfg.DataDir))
	if err != nil || !pool.AppendCertsFromPEM(caPEM) {
		t.Fatalf("read CA: %v", err)
	}
	if len(chain) != 1 || !chain[0].Equal(h.srv.ca.cert) {
		t.Fatalf("p12 should carry the CA certificate")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("client cert doesn't verify against the CA: %v", err)
	}

	good := map[string]string{"X-NotifyHub-Proxy": secret, "X-Client-Verify": "SUCCESS", "X-Client-Cert-Fingerprint": fp}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range good {
			m[a] = b
		}
		m[k] = v
		return m
	}
	st, me := h.doHeaders("GET", "/api/admin/me", good, nil)
	if st != 200 || me["device"].(map[string]any)["name"] != "iPhone" || me["receiverAuth"] != "mtls" {
		t.Fatalf("me with cert: %d %v", st, me)
	}
	// nginx's colon-separated / uppercase forms are accepted too.
	if st, _ := h.doHeaders("GET", "/api/admin/me", with("X-Client-Cert-Fingerprint", strings.ToUpper(fp)), nil); st != 200 {
		t.Fatalf("uppercase fingerprint: %d", st)
	}
	for name, hdr := range map[string]map[string]string{
		"wrong proxy secret":  with("X-NotifyHub-Proxy", "nope"),
		"no proxy secret":     with("X-NotifyHub-Proxy", ""),
		"verify failed":       with("X-Client-Verify", "FAILED:certificate has expired"),
		"unknown fingerprint": with("X-Client-Cert-Fingerprint", strings.Repeat("a", 40)),
	} {
		if st, _ := h.doHeaders("GET", "/api/admin/me", hdr, nil); st != 403 {
			t.Errorf("%s: %d, want 403", name, st)
		}
	}
	// Device tokens mean nothing in mtls mode.
	if st, _ := h.doHeaders("GET", "/api/admin/me", map[string]string{"Authorization": "Bearer " + fp}, nil); st != 403 {
		t.Errorf("bearer junk: %d", st)
	}

	// Revoking the device refuses its certificate immediately.
	id := r["deviceId"].(string)
	h.must(200, "POST", "/api/admin/devices/"+id+"/revoke", h.admin, nil)
	if st, _ := h.doHeaders("GET", "/api/admin/me", good, nil); st != 403 {
		t.Fatalf("revoked cert: %d, want 403", st)
	}

	// Senders still need a key.
	h.must(401, "POST", "/api/notify", "", map[string]string{"body": "x"})
	key2 := h.newSender("CI", "https://ci.example.com")
	h.must(200, "POST", "/api/notify", key2, map[string]string{"body": "x"})

	// The CA survives a restart.
	srv2, err := New(h.srv.cfg, fstest.MapFS{}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if !srv2.ca.cert.Equal(h.srv.ca.cert) {
		t.Fatal("CA was regenerated on restart")
	}
}

func TestConfigValidation(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"legacy AUTH":         {"AUTH": "false"},
		"mtls without secret": {"RECEIVER_AUTH": "mtls"},
		"short secret":        {"RECEIVER_AUTH": "mtls", "PROXY_SECRET": "short"},
		"bad receiver auth":   {"RECEIVER_AUTH": "cookie"},
		"bad sender auth":     {"SENDER_AUTH": "maybe"},
	} {
		for k, v := range env {
			t.Setenv(k, v)
		}
		if _, err := LoadConfig(""); err == nil {
			t.Errorf("%s: expected an error", name)
		}
		for k := range env {
			os.Unsetenv(k)
		}
	}
	t.Setenv("RECEIVER_AUTH", "mtls")
	t.Setenv("PROXY_SECRET", "0123456789abcdef0123")
	c, err := LoadConfig("")
	if err != nil || c.SenderAuth != "key" || c.CertValidity != 730*24*time.Hour {
		t.Fatalf("defaults: %+v %v", c, err)
	}
}

func TestAutoPair(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.AutoPair = true })
	r := h.must(200, "POST", "/api/pair/request", "", nil)
	if r["status"] != "approved" || r["token"] == "" {
		t.Fatalf("auto pair = %v", r)
	}
	h.must(200, "GET", "/api/admin/me", r["token"].(string), nil)
}

func TestRateLimitAndPendingCap(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.MaxPending = 3 })
	for i := 0; i < 5; i++ {
		if st, _ := h.do("POST", "/api/pair/request", "", nil, "10.1.1.1"); st != 200 && st != 429 {
			t.Fatalf("request %d: %d", i, st)
		}
	}
	if st, _ := h.do("POST", "/api/pair/request", "", nil, "10.1.1.1"); st != 429 {
		t.Fatalf("6th request from one IP: %d, want 429", st)
	}
	// Pending cap is global: 3 were accepted above.
	if st, out := h.do("POST", "/api/pair/request", "", nil, "10.2.2.2"); st != 429 {
		t.Fatalf("over pending cap: %d %v", st, out)
	}
}

func TestNotifyRateLimits(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.SenderAuth, c.ReceiverAuth = "none", "none"; c.NotifyPerIP = 3; c.NotifyGlobal = 5 })
	send := func(ip string, body any) int {
		st, _ := h.do("POST", "/api/notify", "", body, ip)
		return st
	}
	ok := map[string]string{"body": "x"}
	// Per IP: 3 per minute.
	for i := 0; i < 3; i++ {
		if st := send("10.0.0.1", ok); st != 200 {
			t.Fatalf("send %d: %d", i, st)
		}
	}
	if st := send("10.0.0.1", ok); st != 429 {
		t.Fatalf("4th send from one IP: %d, want 429", st)
	}
	// Invalid requests don't use the hub-wide budget.
	if st := send("10.0.0.2", map[string]string{"title": "no body"}); st != 400 {
		t.Fatalf("bad request: %d", st)
	}
	// Hub-wide: 5 per minute; 3 used above.
	if st := send("10.0.0.3", ok); st != 200 {
		t.Fatalf("send from new IP: %d", st)
	}
	if st := send("10.0.0.4", ok); st != 200 {
		t.Fatalf("send from new IP: %d", st)
	}
	if st := send("10.0.0.5", ok); st != 429 {
		t.Fatalf("over hub-wide cap: %d, want 429", st)
	}
	// Windows reset after a minute.
	h.clock = h.clock.Add(61 * time.Second)
	if st := send("10.0.0.1", ok); st != 200 {
		t.Fatalf("after window: %d", st)
	}
}

func TestAPIRateLimit(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.SenderAuth, c.ReceiverAuth = "none", "none"; c.APIPerIP = 4 })
	for i := 0; i < 4; i++ {
		h.must(200, "GET", "/api/admin/me", "", nil)
	}
	h.must(429, "GET", "/api/admin/me", "", nil)
	if st, _ := h.do("GET", "/api/admin/me", "", nil, "10.9.9.9"); st != 200 {
		t.Fatalf("other IP: %d", st)
	}
}

func TestResetAdminKeyKeepsDevices(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.AutoPair = true })
	dev := h.must(200, "POST", "/api/pair/request", "", nil)["token"].(string)
	newKey, err := ResetAdminKey(h.srv.cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	h.must(401, "GET", "/api/admin/me", h.admin, nil)
	h.must(200, "GET", "/api/admin/me", newKey, nil)
	h.must(200, "GET", "/api/admin/me", dev, nil)
}

func TestStatePersistsAcrossRestart(t *testing.T) {
	h := newHarness(t, nil)
	key := h.newSender("CI", "https://ci.example.com")
	srv2, err := New(h.srv.cfg, fstest.MapFS{}, "test")
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	h.ts = ts2
	h.must(200, "POST", "/api/notify", key, map[string]string{"body": "after restart"})
	b, _ := os.ReadFile(filepath.Join(h.srv.cfg.DataDir, "state.json"))
	if bytes.Contains(b, []byte(key)) || bytes.Contains(b, []byte(h.admin)) {
		t.Fatal("plaintext secret found in state.json")
	}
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

func TestPushDeliveryAndGoneCleanup(t *testing.T) {
	h := newHarness(t, nil)
	fake := &fakePushService{hits: map[string]int{}, status: map[string]int{"/gone": 410}}
	push := httptest.NewTLSServer(fake)
	defer push.Close()
	h.srv.pusher.client = push.Client()

	h.must(200, "POST", "/api/admin/subscribe", h.admin, fakeSubscription(t, push.URL+"/ok"))
	h.must(200, "POST", "/api/admin/subscribe", h.admin, fakeSubscription(t, push.URL+"/gone"))
	h.must(400, "POST", "/api/admin/subscribe", h.admin, fakeSubscription(t, "http://insecure.example/x"))
	// Re-subscribing the same endpoint replaces it rather than duplicating.
	h.must(200, "POST", "/api/admin/subscribe", h.admin, fakeSubscription(t, push.URL+"/ok"))

	key := h.newSender("CI", "https://ci.example.com")
	r := h.must(200, "POST", "/api/notify", key, map[string]string{"title": "T", "body": "hello"})
	if r["sent"] != 2.0 || r["delivered"] != 1.0 {
		t.Fatalf("first send = %v", r)
	}
	r = h.must(200, "POST", "/api/notify", key, map[string]string{"body": "again"})
	if r["sent"] != 1.0 || r["delivered"] != 1.0 {
		t.Fatalf("second send (gone sub removed) = %v", r)
	}
	if fake.hits["/gone"] != 1 || fake.hits["/ok"] != 2 {
		t.Fatalf("hits = %v", fake.hits)
	}
	for _, a := range fake.auths {
		if !strings.HasPrefix(a, "vapid t=") {
			t.Fatalf("missing VAPID auth header: %q", a)
		}
	}
	r = h.must(200, "POST", "/api/admin/test", h.admin, nil)
	if r["delivered"] != 1.0 {
		t.Fatalf("test push = %v", r)
	}
}

func TestEncodePayloadFits(t *testing.T) {
	p := pushPayload{ID: "x", Title: strings.Repeat("標", 200), Body: strings.Repeat("😀", maxBodyRunes), URL: "https://e.com/" + strings.Repeat("a", 500)}
	if b := encodePayload(p); len(b) > maxPayload {
		t.Fatalf("payload %d bytes > %d", len(b), maxPayload)
	}
}

func TestSameOrigin(t *testing.T) {
	base, _ := parseWebURL("https://ci.example.com/x")
	for raw, want := range map[string]bool{
		"https://ci.example.com/runs/1":    true,
		"https://CI.example.com/":          true,
		"http://ci.example.com/":           false,
		"https://ci.example.com:8443/":     false,
		"https://evil.com/?ci.example.com": false,
	} {
		u, err := parseWebURL(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := sameOrigin(u, base); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
}

// selfSignedPEM returns a client certificate (as Cloudflare would issue)
// in PEM form, plus its DER bytes.
func selfSignedPEM(t *testing.T, notAfter time.Time) (string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "Cloudflare-issued test cert"},
		NotBefore:    notAfter.Add(-48 * time.Hour),
		NotAfter:     notAfter,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), der
}

func TestCloudflareReceivers(t *testing.T) {
	const proxy, edge = "proxy-secret-0123456789", "edge-secret-0123456789ab"
	h := newHarness(t, func(c *Config) { c.ReceiverAuth, c.ProxySecret, c.EdgeSecret = "cloudflare", proxy, edge })

	// No headers: refused. Certificates aren't issued by the hub in this mode.
	h.must(403, "GET", "/api/admin/me", "", nil)
	h.must(404, "POST", "/api/admin/certs", h.admin, map[string]string{"name": "x"})
	h.must(404, "POST", "/api/pair/request", "", nil)

	certPEM, der := selfSignedPEM(t, time.Now().Add(365*24*time.Hour))
	fp := FingerprintSHA256(der)

	// Register the device by its certificate (the CLI uses the admin key).
	h.must(400, "POST", "/api/admin/devices", h.admin, map[string]string{"name": "iPhone", "cert": "not a cert"})
	h.must(400, "POST", "/api/admin/devices", h.admin, map[string]string{"name": "", "cert": certPEM})
	expiredPEM, _ := selfSignedPEM(t, time.Now().Add(-time.Hour))
	h.must(400, "POST", "/api/admin/devices", h.admin, map[string]string{"name": "Old", "cert": expiredPEM})
	r := h.must(200, "POST", "/api/admin/devices", h.admin, map[string]string{"name": "iPhone", "cert": "junk before\n" + certPEM})
	if r["sha256"] != fp {
		t.Fatalf("sha256 = %v, want %s", r["sha256"], fp)
	}
	h.must(409, "POST", "/api/admin/devices", h.admin, map[string]string{"name": "Again", "cert": certPEM})

	good := map[string]string{"X-NotifyHub-Proxy": proxy, "X-NotifyHub-Edge": edge, "X-NotifyHub-Cert-Sha256": fp}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range good {
			m[a] = b
		}
		m[k] = v
		return m
	}
	st, me := h.doHeaders("GET", "/api/admin/me", good, nil)
	if st != 200 || me["device"].(map[string]any)["name"] != "iPhone" || me["receiverAuth"] != "cloudflare" {
		t.Fatalf("me: %d %v", st, me)
	}
	// Colon-separated / uppercase fingerprints are accepted too.
	colon := ""
	for i := 0; i < len(fp); i += 2 {
		if i > 0 {
			colon += ":"
		}
		colon += strings.ToUpper(fp[i : i+2])
	}
	if st, _ := h.doHeaders("GET", "/api/admin/me", with("X-NotifyHub-Cert-Sha256", colon), nil); st != 200 {
		t.Fatalf("colon fingerprint: %d", st)
	}
	for name, hdr := range map[string]map[string]string{
		"no edge secret (other Cloudflare zone)": with("X-NotifyHub-Edge", ""),
		"wrong edge secret":                      with("X-NotifyHub-Edge", "nope"),
		"no proxy secret (local process)":        with("X-NotifyHub-Proxy", ""),
		"unknown fingerprint":                    with("X-NotifyHub-Cert-Sha256", strings.Repeat("a", 64)),
		"no fingerprint":                         with("X-NotifyHub-Cert-Sha256", ""),
		"sha1-length fingerprint":                with("X-NotifyHub-Cert-Sha256", fp[:40]),
	} {
		if st, _ := h.doHeaders("GET", "/api/admin/me", hdr, nil); st != 403 {
			t.Errorf("%s: %d, want 403", name, st)
		}
	}
	// nginx-style mTLS headers mean nothing in this mode.
	if st, _ := h.doHeaders("GET", "/api/admin/me", map[string]string{
		"X-NotifyHub-Proxy": proxy, "X-Client-Verify": "SUCCESS", "X-Client-Cert-Fingerprint": Fingerprint(der),
	}, nil); st != 403 {
		t.Errorf("mtls headers in cloudflare mode: %d", st)
	}

	// A device with a certificate can add another device.
	other, _ := selfSignedPEM(t, time.Now().Add(24*time.Hour))
	if st, _ := h.doHeaders("POST", "/api/admin/devices", good, map[string]string{"name": "Laptop", "cert": other}); st != 200 {
		t.Fatalf("add device from a device: %d", st)
	}

	// Revoking refuses the certificate immediately; re-registering it is allowed.
	h.must(200, "POST", "/api/admin/devices/"+r["deviceId"].(string)+"/revoke", h.admin, nil)
	if st, _ := h.doHeaders("GET", "/api/admin/me", good, nil); st != 403 {
		t.Fatalf("revoked: %d", st)
	}
	h.must(200, "POST", "/api/admin/devices", h.admin, map[string]string{"name": "iPhone again", "cert": certPEM})
	if st, _ := h.doHeaders("GET", "/api/admin/me", good, nil); st != 200 {
		t.Fatalf("re-registered: %d", st)
	}

	// Senders are unaffected: bearer key required.
	h.must(401, "POST", "/api/notify", "", map[string]string{"body": "x"})
}

func TestIssuedCertsCarrySHA256(t *testing.T) {
	h := newHarness(t, func(c *Config) {
		c.ReceiverAuth, c.ProxySecret, c.CertValidity = "mtls", "proxy-secret-0123456789", 24*time.Hour
	})
	r := h.must(200, "POST", "/api/admin/certs", h.admin, map[string]string{"name": "Phone"})
	var dev *Device
	h.srv.store.Read(func(st *State) { dev = st.Devices[0] })
	if len(dev.CertSHA256) != 64 || dev.CertFingerprint != r["fingerprint"] {
		t.Fatalf("device = %+v", dev)
	}
}

func TestCloudflareConfigValidation(t *testing.T) {
	t.Setenv("RECEIVER_AUTH", "cloudflare")
	t.Setenv("PROXY_SECRET", "0123456789abcdef0123")
	if _, err := LoadConfig(""); err == nil || !strings.Contains(err.Error(), "CF_EDGE_SECRET") {
		t.Fatalf("want CF_EDGE_SECRET error, got %v", err)
	}
	t.Setenv("CF_EDGE_SECRET", "abcdef0123456789abcdef")
	if c, err := LoadConfig(""); err != nil || c.EdgeSecret == "" {
		t.Fatalf("valid config: %v", err)
	}
}
