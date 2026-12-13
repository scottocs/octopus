// Package pisa implements PACE's Pisa RABA (Fig. 4, round zero) and Pillar
// continuation (Fig. 2). FIN uses reproposal.
// Messages must arrive over an authenticated channel. State is event-loop owned.
package pisa

import "fmt"

const Bottom = -1

type Message struct {
	Instance string
	Round    uint64
	Kind     string
	Value    int
	Aux      int
}
type Host interface {
	Broadcast(Message)
	Coin(string) ([]byte, bool)
	Decide(string, int)
}
type roundState struct {
	bvals    [2]map[string]int
	bvalSent [2]bool
	bin      [2]bool
	delta    [2]bool
	aux      map[string]Message
	auxOrder []string
	auxSent  bool
}
type instance struct {
	started      bool
	reproposed   bool
	biased       bool
	round        uint64
	majority     int
	previousCoin int
	decided      bool
	halted       bool
	value        int
	rounds       map[uint64]*roundState
	finishes     [2]map[string]bool
}
type Engine struct {
	N, F, Q   int
	host      Host
	instances map[string]*instance
}

func New(n, f, q int, h Host) *Engine { return &Engine{n, f, q, h, map[string]*instance{}} }
func (e *Engine) get(id string) *instance {
	s := e.instances[id]
	if s == nil {
		s = &instance{majority: Bottom, rounds: map[uint64]*roundState{}, finishes: [2]map[string]bool{{}, {}}}
		e.instances[id] = s
	}
	return s
}
func (s *instance) at(r uint64) *roundState {
	v := s.rounds[r]
	if v == nil {
		v = &roundState{bvals: [2]map[string]int{{}, {}}, aux: map[string]Message{}}
		s.rounds[r] = v
	}
	return v
}
func (e *Engine) Start(id string, value int, biased bool) {
	if value != 0 && value != 1 {
		return
	}
	s := e.get(id)
	if s.started || s.halted {
		return
	}
	s.started = true
	s.biased = biased
	e.bval(id, s, 0, value)
	if biased && value == 1 {
		r := s.at(0)
		r.bin[1] = true
		r.delta[1] = true
		e.aux(id, s, r, 1, 1)
	}
	e.advance(id, s)
}
func (e *Engine) Repropose(id string) {
	s := e.get(id)
	if !s.started || !s.biased || s.reproposed || s.decided {
		return
	}
	s.reproposed = true
	e.bval(id, s, 0, 1)
	e.advance(id, s)
}
func (e *Engine) bval(id string, s *instance, r uint64, v int) {
	rs := s.at(r)
	if rs.bvalSent[v] {
		return
	}
	rs.bvalSent[v] = true
	maj := s.majority
	if r == 0 {
		maj = Bottom
	}
	e.host.Broadcast(Message{id, r, "bval", v, maj})
}
func (e *Engine) aux(id string, s *instance, r *roundState, a, b int) {
	if r.auxSent {
		return
	}
	r.auxSent = true
	e.host.Broadcast(Message{id, s.round, "aux", a, b})
}
func (e *Engine) Handle(sender string, m Message) {
	if m.Value < Bottom || m.Value > 1 || m.Aux < Bottom || m.Aux > 1 {
		return
	}
	s := e.get(m.Instance)
	if s.halted {
		return
	}
	if m.Kind == "finish" {
		if m.Value < 0 {
			return
		}
		s.finishes[m.Value][sender] = true
		if len(s.finishes[m.Value]) >= e.F+1 {
			e.decide(m.Instance, s, m.Value)
		}
		if len(s.finishes[m.Value]) >= e.Q {
			s.halted = true
			s.rounds = nil
		}
		return
	}
	if m.Round > s.round+128 {
		return
	}
	r := s.at(m.Round)
	switch m.Kind {
	case "bval":
		if m.Value < 0 {
			return
		}
		if _, ok := r.bvals[m.Value][sender]; !ok {
			r.bvals[m.Value][sender] = m.Aux
		}
	case "aux":
		if m.Aux < 0 {
			return
		}
		if _, ok := r.aux[sender]; !ok {
			r.aux[sender] = m
			r.auxOrder = append(r.auxOrder, sender)
		}
	default:
		return
	}
	if s.started {
		e.advance(m.Instance, s)
	}
}
func (e *Engine) Poll() {
	for id, s := range e.instances {
		if s.started && !s.halted {
			e.advance(id, s)
		}
	}
}
func (e *Engine) Decided(id string) (int, bool) {
	s := e.instances[id]
	if s == nil {
		return 0, false
	}
	return s.value, s.decided
}
func (e *Engine) Release(id string) {
	if s := e.instances[id]; s != nil && s.halted {
		s.rounds = nil
		s.finishes = [2]map[string]bool{{}, {}}
	}
}
func (e *Engine) decide(id string, s *instance, v int) {
	if s.decided {
		return
	}
	s.decided = true
	s.value = v
	e.host.Broadcast(Message{id, s.round, "finish", v, Bottom})
	e.host.Decide(id, v)
}

func (e *Engine) advance(id string, s *instance) {
	for !s.halted {
		r := s.at(s.round)
		for v := 0; v < 2; v++ {
			if len(r.bvals[v]) >= e.F+1 {
				e.bval(id, s, s.round, v)
				if s.biased && s.round == 0 && v == 1 {
					r.bin[1] = true
					r.delta[1] = true
					e.aux(id, s, r, 1, 1)
				}
			}
			if len(r.bvals[v]) >= e.Q && !r.bin[v] {
				r.bin[v] = true
				if s.round == 0 {
					r.delta[v] = true
				} else {
					allV, noOpp := true, true
					for _, by := range r.bvals {
						for _, maj := range by {
							if maj != v {
								allV = false
							}
							if maj == 1-v {
								noOpp = false
							}
						}
					}
					r.delta[v] = (v != s.previousCoin && allV) || (v == s.previousCoin && noOpp)
				}
				a := Bottom
				if r.delta[v] {
					a = v
				}
				e.aux(id, s, r, a, v)
			}
		}
		vals, avals := []int{}, []int{}
		for _, sender := range r.auxOrder {
			m := r.aux[sender]
			if !r.bin[m.Aux] || (m.Value >= 0 && !r.bin[m.Value]) {
				continue
			}
			if s.round > 0 && ((r.delta[0] && m.Value == 1) || (r.delta[1] && m.Value == 0)) {
				continue
			}
			vals = append(vals, m.Value)
			avals = append(avals, m.Aux)
			if len(vals) == e.Q {
				break
			}
		}
		if len(vals) < e.Q {
			return
		}
		coin := 1
		if !(s.biased && s.round == 0) {
			raw, ready := e.host.Coin(fmt.Sprintf("pisa/%s/%d", id, s.round))
			if !ready {
				return
			}
			coin = int(raw[0] & 1)
		}
		est, maj := Bottom, Bottom
		for b := 0; b < 2; b++ {
			if support(vals, b) >= e.Q {
				est = b
				maj = b
				if (s.biased && s.round == 0 && b == 1) || (!(s.biased && s.round == 0) && b == coin) {
					e.decide(id, s, b)
				}
				break
			}
		}
		if s.biased && s.round == 0 {
			if est == Bottom {
				est = 1
				maj = 1
			}
		} else if est == Bottom && s.round > 0 {
			for b := 0; b < 2; b++ {
				if support(avals, b) >= e.Q {
					est = b
					maj = b
					if b == s.previousCoin && b == coin {
						e.decide(id, s, b)
					}
					break
				}
			}
			if est == Bottom && contains(avals, 0) && contains(avals, 1) {
				est = s.previousCoin
				maj = est
			}
		}
		if est == Bottom {
			est = coin
			if s.round == 0 {
				maj = coin
			} else {
				maj = majority(vals)
			}
		}
		s.previousCoin = coin
		s.round++
		s.majority = maj
		e.bval(id, s, s.round, est)
	}
}
func contains(v []int, b int) bool {
	for _, x := range v {
		if x == b {
			return true
		}
	}
	return false
}
func support(v []int, b int) int {
	n := 0
	for _, x := range v {
		if x == 1-b {
			return 0
		}
		if x == b {
			n++
		}
	}
	return n
}
func majority(v []int) int {
	for b := 0; b < 2; b++ {
		n := 0
		for _, x := range v {
			if x == b {
				n++
			}
		}
		if n > len(v)/2 {
			return b
		}
	}
	return Bottom
}
