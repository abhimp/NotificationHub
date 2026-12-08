package hub

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// rateLimiter is a fixed-window, per-key limiter held in memory. It's
// fine for a single instance, which is the only supported deployment.
type rateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	buckets map[string]*bucket
}

type bucket struct {
	start time.Time
	n     int
}

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	return &rateLimiter{limit: limit, window: window, buckets: map[string]*bucket{}}
}

func (rl *rateLimiter) allow(key string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if len(rl.buckets) > 10000 {
		for k, b := range rl.buckets {
			if now.Sub(b.start) >= rl.window {
				delete(rl.buckets, k)
			}
		}
	}
	b := rl.buckets[key]
	if b == nil || now.Sub(b.start) >= rl.window {
		rl.buckets[key] = &bucket{start: now, n: 1}
		return true
	}
	if b.n >= rl.limit {
		return false
	}
	b.n++
	return true
}

// clientIP returns the caller's address. Behind nginx (TRUST_PROXY=true)
// it uses X-Real-IP, falling back to the right-most X-Forwarded-For entry,
// which is the one nginx appended and the client can't spoof.
func clientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
			return ip
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := strings.TrimSpace(parts[len(parts)-1]); ip != "" {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
