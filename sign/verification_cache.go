package sign

import (
	"container/list"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
)

// Bound successful results per process. A node normally has one threshold key;
// the key's encoded commitment is nevertheless part of every cache identity.
const thresholdVerificationCacheSize = 8192

var thresholdVerifications = newVerificationCache(thresholdVerificationCacheSize)

type verificationCall struct {
	done chan struct{}
	ok   bool
	err  error
}

type verificationCache struct {
	mu       sync.Mutex
	capacity int
	recent   *list.List
	valid    map[[32]byte]*list.Element
	inflight map[[32]byte]*verificationCall
}

func newVerificationCache(capacity int) *verificationCache {
	return &verificationCache{capacity: capacity, recent: list.New(),
		valid: make(map[[32]byte]*list.Element), inflight: make(map[[32]byte]*verificationCall)}
}

func verificationKey(publicKey, message, signature []byte) [32]byte {
	h := sha256.New()
	var size [8]byte
	for _, field := range [][]byte{publicKey, message, signature} {
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		_, _ = h.Write(size[:])
		_, _ = h.Write(field)
	}
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key
}

// verify merges concurrent identical requests and retains only successful
// checks. Failures never poison a later retry; eviction affects cost only.
func (c *verificationCache) verify(key [32]byte, check func() (bool, error)) (ok bool, err error) {
	c.mu.Lock()
	if hit := c.valid[key]; hit != nil {
		c.recent.MoveToFront(hit)
		c.mu.Unlock()
		return true, nil
	}
	if pending := c.inflight[key]; pending != nil {
		c.mu.Unlock()
		<-pending.done
		return pending.ok, pending.err
	}
	pending := &verificationCall{done: make(chan struct{})}
	c.inflight[key] = pending
	c.mu.Unlock()

	completed := false
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.inflight, key)
		pending.ok, pending.err = ok, err
		if !completed {
			// Preserve the owner's panic while allowing waiters to retry later.
			pending.ok = false
			pending.err = errors.New("threshold verification aborted")
		}
		if completed && ok && err == nil && c.capacity > 0 {
			c.valid[key] = c.recent.PushFront(key)
			if c.recent.Len() > c.capacity {
				oldest := c.recent.Back()
				delete(c.valid, oldest.Value.([32]byte))
				c.recent.Remove(oldest)
			}
		}
		close(pending.done)
	}()
	ok, err = check()
	completed = true
	return ok, err
}
