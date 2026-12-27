//go:build linux

package main

import (
	"math"
	"sync"
	"time"
)

// Everybody on the machine can use the common socket, and each caller the server
// refuses costs it a line in its audit log, which is kept. So a login that is
// refused again and again has to wait, and hears so from here.

const (
	refusalBurst = 20              // refusals a login can have at once
	refusalEvery = 3 * time.Second // and then one more each
)

// refusals counts them for each login. A login gets its number back in full by
// not being refused for a minute.
type refusals struct {
	mu  sync.Mutex
	now func() time.Time
	// spent is when a login's last refusal will be forgotten.
	spent map[uint32]time.Time
}

func newRefusals() *refusals { return &refusals{now: time.Now, spent: map[uint32]time.Time{}} }

// nameless is the entry that all numbers without a login name share. One login
// can have thousands of them for its containers.
const nameless = math.MaxUint32

// refusalKey is the entry for a caller with this number and login name.
func refusalKey(uid uint32, login string) uint32 {
	if login == "" {
		return nameless
	}
	return uid
}

// add counts one refusal.
func (r *refusals) add(key uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for k, t := range r.spent { // as many as logins that were refused lately
		if !t.After(now) {
			delete(r.spent, k)
		}
	}
	from := r.spent[key]
	if from.Before(now) {
		from = now
	}
	r.spent[key] = from.Add(refusalEvery)
}

// full reports whether a login has used up its refusals for now.
func (r *refusals) full(key uint32) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.spent[key].Sub(r.now()) > (refusalBurst-1)*refusalEvery
}
