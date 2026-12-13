package tockowl

import (
	"bytes"
	"crypto/sha256"
)

type roundState struct {
	values     map[int]string
	qc         [3]map[int]*Certificate
	votes      [3]map[int][]byte
	echoed     [3]map[int]string
	own        *Proposal
	digest     string
	phase      int
	pending    []incoming
	coinShares map[int][]byte
	coinSent   bool
	seed       []byte
	bestSent   bool
	best       map[int]*Best
	requests   map[string]int // missing digest -> next recovery peer; no consensus timeout
}

type incoming struct {
	from int
	msg  Message
}

func (e *Engine) at(r uint64) *roundState {
	s := e.states[r]
	if s != nil {
		return s
	}
	s = &roundState{values: map[int]string{}, coinShares: map[int][]byte{}, best: map[int]*Best{}, requests: map[string]int{}}
	for i := 0; i < 3; i++ {
		s.qc[i] = map[int]*Certificate{}
		s.votes[i] = map[int][]byte{}
		s.echoed[i] = map[int]string{}
	}
	e.states[r] = s
	return s
}

func rank(owner int, seed []byte) []byte {
	h := sha256.Sum256(append(append([]byte{}, seed...), encoded(owner)...))
	return h[:]
}

func higher(a, b int, seed []byte) bool {
	c := bytes.Compare(rank(a, seed), rank(b, seed))
	return c > 0 || c == 0 && a > b
}

func (e *Engine) max(values map[int]string, seed []byte) int {
	best := -1
	for p := range values {
		if best < 0 || higher(p, best, seed) {
			best = p
		}
	}
	return best
}

func (e *Engine) maxQC(values map[int]*Certificate, seed []byte) *Certificate {
	var best *Certificate
	for p, c := range values {
		if best == nil || higher(p, best.Owner, seed) {
			best = c
		}
	}
	return best
}
