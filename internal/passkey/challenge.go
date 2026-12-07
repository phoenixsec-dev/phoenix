package passkey

import (
	"crypto/rand"
	"sync"
	"time"
)

// ChallengeTTL is how long a challenge waits for its fingerprint tap.
const ChallengeTTL = 2 * time.Minute

// maxChallenges caps the waiting list so a signed-in page cannot fill memory.
const maxChallenges = 256

// Challenges is the one-use list of challenges this server handed out. Each
// is tied to what it may unlock (Purpose), so a tap meant to show one secret
// can't be spent on another, and a challenge can be taken only once, so a
// recorded answer can't be sent again.
type Challenges struct {
	mu      sync.Mutex
	waiting map[string]challenge
	now     func() time.Time
}

type challenge struct {
	purpose string
	expires time.Time
}

// NewChallenges makes an empty list.
func NewChallenges() *Challenges {
	return &Challenges{waiting: map[string]challenge{}, now: time.Now}
}

// New hands out a fresh 32-byte challenge for purpose, such as
// "show:<login>:<path>".
func (c *Challenges) New(purpose string) []byte {
	b := make([]byte, 32)
	rand.Read(b) // never fails (crypto/rand, Go 1.24+)
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, w := range c.waiting {
		if !now.Before(w.expires) {
			delete(c.waiting, k)
		}
	}
	if len(c.waiting) >= maxChallenges {
		for k := range c.waiting { // drop any one; the oldest ones expire soon anyway
			delete(c.waiting, k)
			break
		}
	}
	c.waiting[string(b)] = challenge{purpose: purpose, expires: now.Add(ChallengeTTL)}
	return b
}

// Take removes the challenge and reports whether it was waiting, unexpired
// and for this purpose. It is gone either way: a wrong guess burns it.
func (c *Challenges) Take(b []byte, purpose string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	w, ok := c.waiting[string(b)]
	delete(c.waiting, string(b))
	return ok && w.purpose == purpose && c.now().Before(w.expires)
}
