package aleabft

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"sync"
)

// SlotEntry tracks one slot in a proposer queue.
type SlotEntry struct {
	Value   []byte
	Present bool
	Used    bool
}

// PriorityQueue implements the paper queue semantics for one proposer.
// A slot can only be filled once, and head always points to the smallest
// priority not removed yet.
type PriorityQueue struct {
	id    uint64
	head  uint64
	slots map[uint64]*SlotEntry
}

func NewPriorityQueue(id uint64) *PriorityQueue {
	return &PriorityQueue{
		id:    id,
		head:  0,
		slots: make(map[uint64]*SlotEntry),
	}
}

func (q *PriorityQueue) ID() uint64 {
	return q.id
}

func (q *PriorityQueue) Head() uint64 {
	return q.head
}

// Enqueue inserts value into slot if slot has not been used before.
func (q *PriorityQueue) Enqueue(slot uint64, value []byte) bool {
	// Slots below the queue head were already delivered. Reject late network
	// duplicates without retaining their original payload as a tombstone.
	if slot < q.head {
		return false
	}
	entry, ok := q.slots[slot]
	if !ok {
		q.slots[slot] = &SlotEntry{Value: cloneBytes(value), Present: true, Used: true}
		return true
	}
	if entry.Used {
		return false
	}
	entry.Value = cloneBytes(value)
	entry.Present = true
	entry.Used = true
	return true
}

// Peek returns the value currently in head slot if present.
func (q *PriorityQueue) Peek() ([]byte, uint64, bool) {
	entry, ok := q.slots[q.head]
	if !ok || !entry.Present {
		return nil, q.head, false
	}
	return cloneBytes(entry.Value), q.head, true
}

// MarkHeadRemoved removes head if present and advances head pointer.
func (q *PriorityQueue) MarkHeadRemoved() bool {
	entry, ok := q.slots[q.head]
	if !ok || !entry.Present {
		return false
	}
	entry.Value = nil
	entry.Present = false
	q.advanceHead()
	return true
}

// RemoveValue removes all queue slots that currently contain value.
// This is used by AC-DELIVER semantics to deduplicate globally.
func (q *PriorityQueue) RemoveValue(value []byte) int {
	removed := 0
	for _, entry := range q.slots {
		if entry.Present && bytes.Equal(entry.Value, value) {
			entry.Value = nil
			entry.Present = false
			removed++
		}
	}
	q.advanceHead()
	return removed
}

func (q *PriorityQueue) advanceHead() {
	for {
		entry, ok := q.slots[q.head]
		if !ok || entry.Present {
			return
		}
		delete(q.slots, q.head)
		q.head++
	}
}

// QueueManager stores one priority queue per proposer and global dedup state.
type QueueManager struct {
	lock        sync.RWMutex
	queues      map[uint64]*PriorityQueue
	delivered   map[string]struct{}
	maxWindow   uint64
	pendingSize map[uint64]uint64
}

func NewQueueManager(nodeNum int, maxWindow uint64) *QueueManager {
	qm := &QueueManager{
		queues:      make(map[uint64]*PriorityQueue, nodeNum),
		delivered:   make(map[string]struct{}),
		maxWindow:   maxWindow,
		pendingSize: make(map[uint64]uint64, nodeNum),
	}
	for i := 0; i < nodeNum; i++ {
		pid := uint64(i)
		qm.queues[pid] = NewPriorityQueue(pid)
	}
	return qm
}

func (m *QueueManager) Enqueue(proposerID uint64, slot uint64, value []byte) bool {
	m.lock.Lock()
	defer m.lock.Unlock()

	q, ok := m.queues[proposerID]
	if !ok {
		q = NewPriorityQueue(proposerID)
		m.queues[proposerID] = q
	}

	if m.maxWindow > 0 && slot > q.Head()+m.maxWindow {
		return false
	}
	if !q.Enqueue(slot, value) {
		return false
	}
	m.pendingSize[proposerID]++
	return true
}

func (m *QueueManager) HeadSlot(proposerID uint64) uint64 {
	m.lock.RLock()
	defer m.lock.RUnlock()
	q, ok := m.queues[proposerID]
	if !ok {
		return 0
	}
	return q.Head()
}

func (m *QueueManager) hasReadyHead() bool {
	m.lock.RLock()
	defer m.lock.RUnlock()
	for _, q := range m.queues {
		if e := q.slots[q.head]; e != nil && e.Present {
			return true
		}
	}
	return false
}

// HeadStatus lets the agreement window inspect readiness without copying blocks.
func (m *QueueManager) HeadStatus(proposerID uint64) (uint64, bool) {
	m.lock.RLock()
	defer m.lock.RUnlock()
	q := m.queues[proposerID]
	if q == nil {
		return 0, false
	}
	entry := q.slots[q.head]
	return q.head, entry != nil && entry.Present
}

func (m *QueueManager) PeekHead(proposerID uint64) ([]byte, uint64, bool) {
	m.lock.RLock()
	defer m.lock.RUnlock()
	q, ok := m.queues[proposerID]
	if !ok {
		return nil, 0, false
	}
	return q.Peek()
}

func (m *QueueManager) MarkHeadRemoved(proposerID uint64) bool {
	m.lock.Lock()
	defer m.lock.Unlock()
	q, ok := m.queues[proposerID]
	if !ok {
		return false
	}
	ok = q.MarkHeadRemoved()
	if ok && m.pendingSize[proposerID] > 0 {
		m.pendingSize[proposerID]--
	}
	return ok
}

func (m *QueueManager) DequeueEverywhere(value []byte) int {
	m.lock.Lock()
	defer m.lock.Unlock()

	h := hashValue(value)
	if _, seen := m.delivered[h]; seen {
		return 0
	}
	m.delivered[h] = struct{}{}

	removed := 0
	for pid, q := range m.queues {
		r := q.RemoveValue(value)
		removed += r
		if r > 0 {
			if m.pendingSize[pid] >= uint64(r) {
				m.pendingSize[pid] -= uint64(r)
			} else {
				m.pendingSize[pid] = 0
			}
		}
	}
	return removed
}

func (m *QueueManager) IsDelivered(value []byte) bool {
	m.lock.RLock()
	defer m.lock.RUnlock()
	_, ok := m.delivered[hashValue(value)]
	return ok
}

// GetPendingSize returns the number of pending items for a specific proposer.
func (m *QueueManager) GetPendingSize(proposerID uint64) uint64 {
	m.lock.RLock()
	defer m.lock.RUnlock()
	return m.pendingSize[proposerID]
}

func hashValue(value []byte) string {
	h := sha256.Sum256(value)
	return hex.EncodeToString(h[:])
}

func cloneBytes(in []byte) []byte {
	if in == nil {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
