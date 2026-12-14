package aleabft

import (
	"slices"
	"sync"
	"time"
)

// Observe only local VAL-to-delivery intervals. Remote clocks and recovered
// blocks are not samples of local VCBC duration.
type broadcastTiming struct {
	mu      sync.Mutex
	started map[uint64]time.Time
	history map[uint64][]time.Duration
}

func (b *broadcastTiming) start(id uint64, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.started == nil {
		b.started = make(map[uint64]time.Time)
	}
	if _, ok := b.started[id]; !ok {
		b.started[id] = now
	}
}

func (b *broadcastTiming) finish(id, proposer uint64, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	start, ok := b.started[id]
	if !ok {
		return
	}
	delete(b.started, id)
	if b.history == nil {
		b.history = make(map[uint64][]time.Duration)
	}
	samples := b.history[proposer]
	if len(samples) == 64 {
		samples = samples[1:]
	}
	b.history[proposer] = append(samples, now.Sub(start))
}

func (b *broadcastTiming) expected(id, proposer uint64) time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	start, ok := b.started[id]
	if !ok || len(b.history[proposer]) == 0 {
		return time.Time{}
	}
	samples := slices.Clone(b.history[proposer])
	slices.Sort(samples)
	return start.Add(samples[len(samples)*95/100])
}

// Mir's director waits for work when all queues are empty, and briefly
// defers a negative input for an observed, still-running broadcast. Bound
// both waits from the first check so repeated messages cannot postpone 0.
func (a *agreement) deferZero(proposer, slot uint64, now time.Time) bool {
	if a.stallLimit.IsZero() {
		a.stallLimit = now.Add(10 * time.Second)
	}
	n := a.n
	deadline := n.timing.expected(slot*uint64(n.NodeNum)+proposer, proposer)
	if !n.queues.hasReadyHead() || deadline.After(a.stallLimit) {
		deadline = a.stallLimit
	}
	a.retryAt = deadline
	return now.Before(deadline)
}
