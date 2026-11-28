package auth

import (
	"sync"
	"time"
)

// LoginLimiter rate-limits failed login attempts per source IP.
type LoginLimiter struct {
	mu       sync.Mutex
	fails    map[string]*failState
	maxFails int
	lockTime time.Duration
}

type failState struct {
	count       int
	lockedUntil time.Time
	last        time.Time
}

// NewLoginLimiter creates a limiter locking an IP after maxFails failures.
func NewLoginLimiter(maxFails int, lockTime time.Duration) *LoginLimiter {
	return &LoginLimiter{fails: map[string]*failState{}, maxFails: maxFails, lockTime: lockTime}
}

// Allow reports whether a login attempt from ip may proceed.
func (l *LoginLimiter) Allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.fails[ip]
	if st == nil {
		return true
	}
	if time.Now().Before(st.lockedUntil) {
		return false
	}
	return true
}

// Fail records a failed attempt and locks the IP after maxFails.
func (l *LoginLimiter) Fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.fails[ip]
	if st == nil {
		st = &failState{}
		l.fails[ip] = st
	}
	st.count++
	st.last = time.Now()
	if len(l.fails) > 512 {
		l.purgeLocked() // bounded memory even under a distributed guessing attack
	}
	if st.count >= l.maxFails {
		st.lockedUntil = time.Now().Add(l.lockTime)
		st.count = 0
	}
}

// Success clears failures for ip.
func (l *LoginLimiter) Success(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, ip)
}

// clean removes stale entries every few minutes (called opportunistically).
func (l *LoginLimiter) clean() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.purgeLocked()
}

// purgeLocked drops entries that are no longer locked and have been quiet for lockTime.
func (l *LoginLimiter) purgeLocked() {
	now := time.Now()
	for ip, st := range l.fails {
		if now.After(st.lockedUntil) && now.Sub(st.last) > l.lockTime {
			delete(l.fails, ip)
		}
	}
}
