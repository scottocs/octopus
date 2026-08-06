package aleabft

import "testing"

func TestPriorityQueueSlotSingleWriteAndHeadAdvance(t *testing.T) {
	q := NewPriorityQueue(1)

	if !q.Enqueue(0, []byte("a")) {
		t.Fatalf("enqueue should succeed for empty slot")
	}
	if q.Enqueue(0, []byte("b")) {
		t.Fatalf("slot should be single-write")
	}

	v, slot, ok := q.Peek()
	if !ok || slot != 0 || string(v) != "a" {
		t.Fatalf("unexpected head peek: ok=%v slot=%d val=%q", ok, slot, string(v))
	}

	if !q.MarkHeadRemoved() {
		t.Fatalf("head remove should succeed")
	}
	if _, retained := q.slots[0]; retained {
		t.Fatalf("delivered head slot should release its payload and tombstone")
	}
	if q.Enqueue(0, []byte("late")) {
		t.Fatalf("late payload for a delivered slot must be rejected")
	}
	_, slot, ok = q.Peek()
	if ok || slot != 1 {
		t.Fatalf("head should advance to next slot without value, got ok=%v slot=%d", ok, slot)
	}

	if !q.Enqueue(1, []byte("c")) {
		t.Fatalf("enqueue at new head should succeed")
	}
	v, slot, ok = q.Peek()
	if !ok || slot != 1 || string(v) != "c" {
		t.Fatalf("unexpected second head peek: ok=%v slot=%d val=%q", ok, slot, string(v))
	}
}

func TestPriorityQueueReleasesFutureDeduplicatedPayload(t *testing.T) {
	q := NewPriorityQueue(1)
	value := make([]byte, 1024*1024)
	if !q.Enqueue(2, value) {
		t.Fatal("enqueue future slot")
	}
	if removed := q.RemoveValue(value); removed != 1 {
		t.Fatalf("removed=%d, want 1", removed)
	}
	entry := q.slots[2]
	if entry == nil || entry.Value != nil || entry.Present || !entry.Used {
		t.Fatalf("future tombstone retained payload or lost single-write state: %+v", entry)
	}
	if q.Enqueue(2, []byte("late")) {
		t.Fatal("deduplicated future slot must remain single-write")
	}
}

func TestQueueManagerDequeueEverywhereDedups(t *testing.T) {
	m := NewQueueManager(3, 32)
	value := []byte("tx")

	if !m.Enqueue(0, 0, value) || !m.Enqueue(1, 0, value) {
		t.Fatalf("enqueue should succeed")
	}

	removed := m.DequeueEverywhere(value)
	if removed != 2 {
		t.Fatalf("expected 2 removals, got %d", removed)
	}
	if !m.IsDelivered(value) {
		t.Fatalf("value should be marked delivered")
	}

	removed = m.DequeueEverywhere(value)
	if removed != 0 {
		t.Fatalf("already delivered value should be idempotent, got %d", removed)
	}
}

func TestQueueManagerWindowBackpressure(t *testing.T) {
	m := NewQueueManager(1, 2)
	if !m.Enqueue(0, 0, []byte("a")) {
		t.Fatalf("first enqueue should succeed")
	}
	if !m.Enqueue(0, 2, []byte("b")) {
		t.Fatalf("slot inside window should succeed")
	}
	if m.Enqueue(0, 5, []byte("c")) {
		t.Fatalf("slot outside window should be rejected")
	}
}
