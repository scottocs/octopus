// Package tockowl implements the three-phase broadcast, common-coin priority,
// Best exchange and cross-round parent rules of TockOwl, Algorithms 1 and 2.
// It contains no network or benchmark decisions. The NG adapter supplies
// externally validated certified-position vectors, as in the paper's Section 6.
package tockowl

import (
	"bytes"
	"crypto/sha256"
)

// Host must authenticate the sender of every incoming message. Quorum shares
// and QCs are also checked here, independently of transport authentication.
type Host struct {
	Send          func(int, Message)
	Broadcast     func(Message)
	Author        func([]byte) []byte
	VerifyAuthor  func(int, []byte, []byte) bool
	Sign          func([]byte) []byte
	VerifyPartial func(int, []byte, []byte) bool
	Combine       func(map[int][]byte, []byte) ([]byte, error)
	Verify        func([]byte, []byte) bool
	Valid         func([]byte) bool
	Decide        func([]byte)
	Count         func(string)
}

type Engine struct {
	N, F, Q, ID      int
	Instance         uint64
	Round            uint64
	Host             Host
	states           map[uint64]*roundState
	proposals        map[string]*Proposal
	parent1, parent2 *Certificate
	previousSeed     []byte
	decided          string
	started          bool
	stopped          bool
}

func New(n, f, id int, instance uint64, h Host) *Engine {
	if n < 3*f+1 || f < 0 || id < 0 || id >= n {
		panic("invalid TockOwl committee")
	}
	if h.Count == nil {
		h.Count = func(string) {}
	}
	return &Engine{N: n, F: f, Q: n - f, ID: id, Instance: instance, Host: h, states: map[uint64]*roundState{}, proposals: map[string]*Proposal{}}
}

func (e *Engine) Start(value []byte) {
	if e.started || e.stopped || !e.Host.Valid(value) {
		return
	}
	e.started = true
	e.propose(&Proposal{Value: bytes.Clone(value)})
}

func (e *Engine) DecideHash() string { return e.decided }

func (e *Engine) Stop() { e.stopped = true }

func (e *Engine) drive() {
	if e.stopped {
		return
	}
	for {
		s := e.at(e.Round)
		complete := len(s.values) >= e.Q
		for _, q := range s.qc {
			complete = complete && len(q) >= e.Q
		}
		// Algorithm 2: Finish initiates a share; n-2f shares relay it even if the
		// replica has not locally finished broadcasting. All shares remain verified.
		if !s.coinSent && (complete || len(s.coinShares) >= e.N-2*e.F) {
			s.coinSent = true
			e.broadcast(Message{Kind: "coin", Round: e.Round, Share: e.Host.Sign(e.coinStatement(e.Round))})
			e.Host.Count("coin_sent")
		}
		if len(s.seed) == 0 && len(s.coinShares) >= e.Q {
			sig, err := e.Host.Combine(s.coinShares, e.coinStatement(e.Round))
			if err != nil || !e.Host.Verify(e.coinStatement(e.Round), sig) {
				e.Host.Count("coin_errors")
				return
			}
			h := sha256.Sum256(sig)
			s.seed = h[:]
			e.Host.Count("coin_recovered")
			// Freeze CBC voting at the common coin, not at a wall-clock timeout.
		}
		if len(s.seed) == 0 {
			return
		}
		if !s.bestSent {
			b := &Best{Owner: -1}
			if p := e.max(s.values, s.seed); p >= 0 {
				b.V = s.values[p]
				b.Owner = p
			}
			for i := range b.Q {
				b.Q[i] = e.maxQC(s.qc[i], s.seed)
			}
			// A replica relaying the coin may have an empty local view. An empty Best
			// carries no invented proposal or certificate and still counts as exchange.
			s.bestSent = true
			e.broadcast(Message{Kind: "best", Round: e.Round, Best: b})
			e.Host.Count("best_sent")
		}
		ready := 0
		for from, b := range s.best {
			available := true
			if b.V != "" {
				available = e.fetch(from, e.Round, b.V)
			}
			if !available {
				continue
			}
			if b.V != "" {
				p := e.proposals[b.V]
				if p.Owner != b.Owner || !e.safe(p, e.Round) {
					continue
				}
			}
			valid := true
			for _, c := range b.Q {
				if c != nil {
					p := e.proposals[c.Digest]
					// Each QC was independently verified by apply. Algorithm 2
					// lines 17-18 recover Best(V), not every QC's proposal.
					if p != nil {
						valid = valid && p.Owner == c.Owner && valueHash(p.Value) == c.ValueHash
					}
				}
			}
			if !valid {
				continue
			}
			ready++
			if b.V != "" {
				p := e.proposals[b.V]
				if e.safe(p, e.Round) {
					// The original author signature binds a forwarded proposal to its owner.
					owner := b.Owner
					if owner >= 0 && p.Owner == owner {
						s.values[owner] = b.V
					}
				}
			}
			for i, c := range b.Q {
				if c != nil {
					s.qc[i][c.Owner] = c
				}
			}
		}
		// Shortcut: a QC3 for the globally highest-priority proposer cannot be
		// superseded by an unseen proposal. Keep helping peers after local output.
		best3 := e.maxQC(s.qc[2], s.seed)
		global := 0
		for i := 1; i < e.N; i++ {
			if higher(i, global, s.seed) {
				global = i
			}
		}
		if best3 != nil && best3.Owner == global && e.fetch(best3.Owner, e.Round, best3.Digest) {
			e.commit(best3.Digest)
		}
		if ready < e.Q {
			return
		}
		bestV := e.max(s.values, s.seed)
		best1 := e.maxQC(s.qc[0], s.seed)
		best2 := e.maxQC(s.qc[1], s.seed)
		best3 = e.maxQC(s.qc[2], s.seed)
		if bestV < 0 || best1 == nil || best2 == nil || best3 == nil {
			return
		}
		if bestV == best3.Owner && s.values[bestV] == best3.Digest {
			e.commit(s.values[bestV])
		}
		// The NG multi-value adapter carries the selected parent's value into
		// its next internal round. Recover only this actually selected proposal.
		if !e.fetch(best1.Owner, e.Round, best1.Digest) {
			return
		}
		p := e.proposals[best1.Digest]
		if p.Owner != best1.Owner || valueHash(p.Value) != best1.ValueHash {
			return
		}
		e.parent1, e.parent2 = best1, best2
		e.previousSeed = bytes.Clone(s.seed)
		e.Round++
		e.Host.Count("round_advanced")
		// Round advancement preserves the selected value and carries a verified
		// previous-round phase-1 QC; the phase-2 parent supplies the safety floor.
		e.propose(&Proposal{Value: bytes.Clone(p.Value), Parent: e.parent1})
		e.retry(e.Round)
	}
}

func (e *Engine) commit(d string) {
	p := e.proposals[d]
	if p == nil {
		return
	}
	h := valueHash(p.Value)
	if e.decided != "" {
		if e.decided != h {
			e.Host.Count("conflicting_decisions")
		}
		return
	}
	e.decided = h
	e.Host.Count("decisions")
	e.Host.Decide(bytes.Clone(p.Value))
}
