package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

const (
	loginMaxAttempts     = 10
	loginWindow          = 15 * time.Minute
	resetMaxAttempts     = 3
	resetLockoutDuration = time.Hour
	twoFAMaxAttempts     = 5
	twoFAAccountWindow   = time.Hour
	// loginMaxPerAccount limits password guesses for one account from all addresses. It is high enough
	// that locking somebody out takes many addresses, not just a second one.
	loginMaxPerAccount    = 100
	twoFASessionTTL       = 5 * time.Minute
	maxRateLimiterEntries = 10000
)

var (
	dummyHashOnce     sync.Once
	dummyPasswordHash []byte
)

// getDummyPasswordHash returns a valid bcrypt hash computed once at DefaultCost so login attempts for non-existent users run in uniform time
func getDummyPasswordHash() []byte {
	dummyHashOnce.Do(func() {
		h, err := bcrypt.GenerateFromPassword([]byte("fileline-dummy-password-for-timing-uniformity"), bcrypt.DefaultCost)
		if err == nil {
			dummyPasswordHash = h
		}
	})
	return dummyPasswordHash
}

// twoFASession represents an in-flight 2FA challenge with server-enforced TTL and attempt limit
type twoFASession struct {
	Username  string
	ExpiresAt time.Time
	Attempts  int
	// SessionVersion is the user's at the first step: a password change in between ends the login.
	SessionVersion *int
}

type authBucket struct {
	failures     int
	windowStart  time.Time
	blockedUntil time.Time
}

// authRateLimiter tracks authentication failures per key (such as IP or IP+username)
type authRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*authBucket
}

func newAuthRateLimiter() *authRateLimiter {
	return &authRateLimiter{
		buckets: make(map[string]*authBucket),
	}
}

// authLimit allows max attempts per window for key; reaching it blocks key for lockout.
type authLimit struct {
	key     string
	max     int
	window  time.Duration
	lockout time.Duration
}

// authAttempt is the outcome of reserving one attempt.
type authAttempt struct {
	denied     bool          // the credential must not be checked at all
	locked     bool          // this was the last allowed attempt
	attempts   int           // highest number of attempts so far
	retryAfter time.Duration // when denied or locked
}

// begin counts an attempt against every limit before the credential is checked. Counting only failures
// afterwards would let parallel requests all pass the check first. Call reset or refund on success.
func (l *authRateLimiter) begin(now time.Time, limits ...authLimit) authAttempt {
	l.mu.Lock()
	defer l.mu.Unlock()

	var a authAttempt
	for _, lim := range limits {
		if b, ok := l.buckets[lim.key]; ok && now.Before(b.blockedUntil) {
			a.denied = true
			a.retryAfter = max(a.retryAfter, b.blockedUntil.Sub(now))
		}
	}
	if a.denied {
		return a
	}
	for _, lim := range limits {
		n, locked, retry := l.recordLocked(lim.key, now, lim.max, lim.window, lim.lockout)
		a.attempts = max(a.attempts, n)
		a.locked = a.locked || locked
		a.retryAfter = max(a.retryAfter, retry)
	}
	return a
}

// refund takes back one attempt. Limits shared by several accounts (per address) are refunded, not
// reset, on success: otherwise logging in to one's own account would clear guesses made on others.
func (l *authRateLimiter) refund(lim authLimit) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[lim.key]
	if !ok {
		return
	}
	b.failures--
	if b.failures < lim.max {
		b.blockedUntil = time.Time{}
	}
	if b.failures <= 0 {
		delete(l.buckets, lim.key)
	}
}

func (l *authRateLimiter) check(key string, now time.Time) (blocked bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok || b.blockedUntil.IsZero() {
		return false, 0
	}
	if now.Before(b.blockedUntil) {
		return true, b.blockedUntil.Sub(now)
	}
	delete(l.buckets, key)
	return false, 0
}

func (l *authRateLimiter) recordFailure(key string, now time.Time, maxAttempts int, window, lockout time.Duration) (attempts int, blocked bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.recordLocked(key, now, maxAttempts, window, lockout)
}

func (l *authRateLimiter) recordLocked(key string, now time.Time, maxAttempts int, window, lockout time.Duration) (attempts int, blocked bool, retryAfter time.Duration) {
	b, ok := l.buckets[key]
	if !ok && len(l.buckets) >= maxRateLimiterEntries {
		l.evictLocked(now)
	}
	expired := ok && ((!b.blockedUntil.IsZero() && !now.Before(b.blockedUntil)) || (b.blockedUntil.IsZero() && now.Sub(b.windowStart) > window))
	if !ok || expired {
		b = &authBucket{windowStart: now}
		l.buckets[key] = b
	}

	b.failures++
	if b.failures >= maxAttempts {
		b.blockedUntil = now.Add(lockout)
		return b.failures, true, lockout
	}
	return b.failures, false, 0
}

func (l *authRateLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.buckets, key)
}

// evictLocked makes room for a new entry: expired entries go first, then the oldest one that is not
// blocking anybody, so that filling the table does not lift active blocks.
func (l *authRateLimiter) evictLocked(now time.Time) {
	var oldestKey, oldestBlocked string
	var oldestTime, oldestBlockedTime time.Time
	for k, b := range l.buckets {
		blocked := now.Before(b.blockedUntil)
		if (!b.blockedUntil.IsZero() && !blocked) || (b.blockedUntil.IsZero() && now.Sub(b.windowStart) > resetLockoutDuration) {
			delete(l.buckets, k)
			continue
		}
		if blocked {
			if oldestBlocked == "" || b.blockedUntil.Before(oldestBlockedTime) {
				oldestBlocked, oldestBlockedTime = k, b.blockedUntil
			}
		} else if oldestKey == "" || b.windowStart.Before(oldestTime) {
			oldestKey, oldestTime = k, b.windowStart
		}
	}
	if len(l.buckets) < maxRateLimiterEntries {
		return
	}
	if oldestKey == "" {
		oldestKey = oldestBlocked
	}
	delete(l.buckets, oldestKey)
}

// rateLimitIP returns the part of an address that identifies a client. IPv6 users get a whole /64 or
// more, so counting single addresses would allow unlimited attempts.
func rateLimitIP(addr string) string {
	addr = strings.TrimSpace(addr)
	parsed, ok := parsePeerAddr(addr)
	if !ok {
		return addr
	}
	if parsed.Is6() {
		if prefix, err := parsed.WithZone("").Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return parsed.String()
}

func authRateKey(scope, ip, username string) string {
	username = strings.ToLower(strings.TrimSpace(username))
	if len(username) > 64 {
		// Anything can be typed into a login form; do not keep it in memory.
		sum := sha256.Sum256([]byte(username))
		username = hex.EncodeToString(sum[:])
	}
	return scope + "|" + rateLimitIP(ip) + "|" + username
}

func setRetryAfterHeader(w http.ResponseWriter, d time.Duration) {
	secs := int(d.Seconds())
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", fmt.Sprintf("%d", secs))
}

// matchTOTPStep validates code against secret at now (with +1 30s skew) and returns the matched time-step
func matchTOTPStep(code, secret string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 || secret == "" {
		return 0, false
	}
	baseStep := now.UTC().Unix() / 30
	// Check [baseStep-1, baseStep, baseStep+1]
	for _, offset := range []int64{0, -1, 1} {
		step := baseStep + offset
		stepTime := time.Unix(step*30, 0).UTC()
		ok, err := totp.ValidateCustom(code, secret, stepTime, totp.ValidateOpts{
			Period:    30,
			Skew:      0,
			Digits:    otp.DigitsSix,
			Algorithm: otp.AlgorithmSHA1,
		})
		if err == nil && ok {
			return step, true
		}
	}
	return 0, false
}
