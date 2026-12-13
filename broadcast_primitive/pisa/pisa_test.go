package pisa

import (
	"crypto/sha256"
	"fmt"
	"math/rand"
	"testing"
)

type delivery struct {
	from string
	to   int
	msg  Message
}
type simulation struct {
	engines   []*Engine
	queue     []delivery
	outputs   map[int]int
	n, active int
	seed      int
}
type simHost struct {
	s *simulation
	i int
}

func (h simHost) Broadcast(m Message) {
	for j := 0; j < h.s.active; j++ {
		h.s.queue = append(h.s.queue, delivery{fmt.Sprint(h.i), j, m})
	}
}
func (h simHost) Coin(id string) ([]byte, bool) {
	v := sha256.Sum256([]byte(fmt.Sprint(h.s.seed) + id))
	return v[:], true
}
func (h simHost) Decide(_ string, v int) { h.s.outputs[h.i] = v }
func run(t *testing.T, n int, inputs []int, biased, repropose bool) {
	t.Helper()
	f := (n - 1) / 3
	active := n - f
	for seed := 0; seed < 12; seed++ {
		s := &simulation{outputs: map[int]int{}, n: n, active: active, seed: seed}
		for i := 0; i < active; i++ {
			s.engines = append(s.engines, New(n, f, n-f, simHost{s, i}))
		}
		for i := range s.engines {
			s.engines[i].Start("test", inputs[i%len(inputs)], biased)
		}
		rng := rand.New(rand.NewSource(int64(seed)))
		reproposed := false
		for steps := 0; steps < 100000 && len(s.outputs) < active; steps++ {
			if repropose && !reproposed && (steps == active*active || len(s.queue) == 0) {
				reproposed = true
				for _, e := range s.engines {
					e.Repropose("test")
				}
			}
			if len(s.queue) == 0 {
				for _, e := range s.engines {
					e.Poll()
				}
				if len(s.queue) == 0 {
					break
				}
			}
			j := rng.Intn(len(s.queue))
			d := s.queue[j]
			s.queue[j] = s.queue[len(s.queue)-1]
			s.queue = s.queue[:len(s.queue)-1]
			s.engines[d.to].Handle(d.from, d.msg)
		}
		if len(s.outputs) != active {
			t.Fatalf("n=%d seed=%d outputs=%v queue=%d", n, seed, s.outputs, len(s.queue))
		}
		want := s.outputs[0]
		ones := 0
		for i := 0; i < active; i++ {
			if inputs[i%len(inputs)] == 1 {
				ones++
			}
		}
		if biased && ones >= f+1 && want != 1 {
			t.Fatalf("biased validity failed: %d correct initial ones, output %d", ones, want)
		}
		for i, v := range s.outputs {
			if v != want {
				t.Fatalf("agreement failed node %d=%d want %d", i, v, want)
			}
		}
		if biased && inputs[0] == 1 && len(inputs) == 1 && want != 1 {
			t.Fatal("unanimous one validity")
		}
		if !repropose && inputs[0] == 0 && len(inputs) == 1 && want != 0 {
			t.Fatal("unanimous zero validity")
		}
	}
}
func TestPisaSilentFaultsAndReorderedMessages(t *testing.T) {
	for _, n := range []int{4, 8, 12, 16} {
		for _, input := range []int{0, 1} {
			t.Run(fmt.Sprintf("n%d-v%d", n, input), func(t *testing.T) { run(t, n, []int{input}, true, false) })
		}
		t.Run(fmt.Sprintf("n%d-mixed", n), func(t *testing.T) { run(t, n, []int{0, 1, 1}, true, true) })
	}
}
func TestPillarOrdinaryABA(t *testing.T) {
	for _, n := range []int{4, 8, 12, 16} {
		run(t, n, []int{0, 1}, false, false)
	}
}

func TestPisaReproposalUnblocksMixedInitialInputs(t *testing.T) {
	for _, n := range []int{4, 8, 12, 16} {
		run(t, n, []int{1, 0, 0, 0}, true, true)
	}
}

// A first decider must not strand peers that need its next-round coin share.
// Releasing an application result is separate from halting protocol assistance.
func TestDeciderHelpsUntilFinishQuorum(t *testing.T) {
	n := &simulation{active: 4, outputs: map[int]int{}}
	e := New(4, 1, 3, simHost{n, 0})
	e.Start("secure", 1, true)
	for i := 0; i < 3; i++ {
		e.Handle(fmt.Sprint(i), Message{"secure", 0, "bval", 1, Bottom})
		e.Handle(fmt.Sprint(i), Message{"secure", 0, "aux", 1, 1})
	}
	if v, ok := e.Decided("secure"); !ok || v != 1 {
		t.Fatal("expected local decision 1")
	}
	e.Release("secure")
	s := e.instances["secure"]
	if s.halted || s.round == 0 || s.rounds == nil {
		t.Fatal("local decision stopped helping")
	}
	for i := 0; i < 2; i++ {
		e.Handle(fmt.Sprint(i), Message{"secure", 0, "finish", 1, Bottom})
	}
	if s.halted {
		t.Fatal("f+1 FINISH messages cannot halt assistance")
	}
	e.Handle("2", Message{"secure", 0, "finish", 1, Bottom})
	if !s.halted || s.rounds != nil {
		t.Fatal("FINISH quorum did not release round state")
	}
}
