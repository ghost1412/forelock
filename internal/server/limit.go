package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// WithTokens requires "Authorization: Bearer <token>" on POST /v1/entries,
// with one of the given tokens. Reading stays public.
func WithTokens(tokens []string) Option {
	return func(s *server) {
		for _, t := range tokens {
			s.tokens = append(s.tokens, sha256.Sum256([]byte(t)))
		}
	}
}

// WithRateLimit limits each client address to postRate POSTs and readRate
// other requests per second, with bursts of four seconds' worth. Zero or less
// means no limit. The address is the TCP peer; forwarding headers are not
// trusted.
func WithRateLimit(postRate, readRate float64) Option {
	return func(s *server) { s.posts, s.reads = newLimiter(postRate), newLimiter(readRate) }
}

// authorized reports whether r may append.
func (s *server) authorized(r *http.Request) bool {
	if len(s.tokens) == 0 {
		return true
	}
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	found := 0
	for _, want := range s.tokens {
		found |= subtle.ConstantTimeCompare(sum[:], want[:])
	}
	return found == 1
}

// limit applies the rate limits in front of h.
func (s *server) limit(h http.Handler) http.Handler {
	if s.posts == nil && s.reads == nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l := s.reads
		if r.Method == http.MethodPost {
			l = s.posts
		}
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		if wait := l.take(clientKey(host), time.Now()); wait > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
			writeError(w, http.StatusTooManyRequests, "too many requests; retry later")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// clientKey groups IPv6 addresses by /64, which one client usually holds.
func clientKey(host string) string {
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String()
	}
	return host
}

// limiter is a token bucket per client.
type limiter struct {
	rate, burst float64

	mu      sync.Mutex
	buckets map[string]bucket
	swept   time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter(rate float64) *limiter {
	if !(rate > 0) {
		return nil
	}
	return &limiter{rate: rate, burst: math.Max(1, 4*rate), buckets: map[string]bucket{}}
}

// take spends one token of client. A positive result means there was none,
// and says how long until there is.
func (l *limiter) take(client string, now time.Time) time.Duration {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	refilled := func(b bucket) float64 { return math.Min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate) }
	if now.Sub(l.swept) > time.Minute {
		// A bucket that has refilled is the same as no bucket.
		for k, b := range l.buckets {
			if refilled(b) >= l.burst {
				delete(l.buckets, k)
			}
		}
		l.swept = now
	}
	b, ok := l.buckets[client]
	if ok {
		b.tokens, b.last = refilled(b), now
	} else {
		b = bucket{tokens: l.burst, last: now}
	}
	if b.tokens < 1 {
		l.buckets[client] = b
		return time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
	}
	b.tokens--
	l.buckets[client] = b
	return 0
}
