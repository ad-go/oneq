// Rate limiting: a direct port of rendezvous_server.Bucket (token bucket) and oneqrelay.LoginGuard
// (per-key brute-force lock-out with exponential backoff, 60s/120s/.../15min cap) — same constants
// (RELAY_PPS=4000, RELAY_BPS=8MiB, LOGIN_MAX_FAILS=5, LOGIN_LOCK=60s), same formulas.
package main

import (
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	relayPPS      = 4000.0
	relayBPS      = 8 * 1024 * 1024
	loginMaxFails = 5
	loginLock     = 60.0
	httpRPS       = 30.0
)

type bucket struct {
	rate, burst, tokens float64
	last                time.Time
}

func newBucket(rate, burst float64) *bucket {
	return &bucket{rate: rate, burst: burst, tokens: burst, last: time.Now()}
}

func (b *bucket) take(n float64) bool {
	now := time.Now()
	b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	if b.tokens >= n {
		b.tokens -= n
		return true
	}
	return false
}

// loginGuard mirrors LoginGuard exactly: failure() backs off 60s, 120s, 240s, ... capped at 900s;
// success() clears the key; blocked() returns remaining lock seconds (0 if not locked).
type loginGuard struct {
	mu    sync.Mutex
	state map[string]*guardEntry
}

type guardEntry struct {
	fails      int
	lockedUntil time.Time
	lastLockLen float64
}

func newLoginGuard() *loginGuard { return &loginGuard{state: map[string]*guardEntry{}} }

func (g *loginGuard) blocked(keys ...string) float64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	max := 0.0
	for _, k := range keys {
		if e, ok := g.state[k]; ok {
			if d := e.lockedUntil.Sub(now).Seconds(); d > max {
				max = d
			}
		}
	}
	return max
}

func (g *loginGuard) failure(keys ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.state) > 20000 {
		g.state = map[string]*guardEntry{}
	}
	now := time.Now()
	for _, k := range keys {
		e, ok := g.state[k]
		if !ok {
			e = &guardEntry{}
			g.state[k] = e
		}
		e.fails++
		if e.fails >= loginMaxFails {
			next := e.lastLockLen * 2
			if next < loginLock {
				next = loginLock
			}
			if next > 900 {
				next = 900
			}
			e.lastLockLen = next
			e.lockedUntil = now.Add(time.Duration(next * float64(time.Second)))
			e.fails = 0
		}
	}
}

func (g *loginGuard) success(keys ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, k := range keys {
		delete(g.state, k)
	}
}

// httpRateLimit mirrors check_rate: one bucket per client IP, 30 rps / burst 60.
type httpRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

func newHTTPRateLimiter() *httpRateLimiter {
	return &httpRateLimiter{buckets: map[string]*bucket{}}
}

func (h *httpRateLimiter) allow(ip string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, ok := h.buckets[ip]
	if !ok {
		if len(h.buckets) > 20000 {
			h.buckets = map[string]*bucket{}
		}
		b = newBucket(httpRPS, httpRPS*2)
		h.buckets[ip] = b
	}
	return b.take(1)
}

func clientIP(req *http.Request) string {
	if h, _, err := net.SplitHostPort(req.RemoteAddr); err == nil {
		return h
	}
	return req.RemoteAddr
}

func rateLimited(rl *httpRateLimiter, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if !rl.allow(clientIP(req)) {
			http.Error(w, "rate limit", http.StatusTooManyRequests)
			return
		}
		next(w, req)
	}
}
