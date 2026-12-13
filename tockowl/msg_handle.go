package tockowl

import (
	"bytes"
	"fmt"
)

func (e *Engine) validQC(c *Certificate, r uint64, phase int) bool {
	return c != nil && c.Round == r && c.Phase == phase && c.Owner >= 0 && c.Owner < e.N && len(c.Digest) == 64 && len(c.ValueHash) == 64 && e.Host.Verify(e.statement(c), c.Signature)
}

func (e *Engine) proposalValid(p *Proposal, r uint64) bool {
	if p == nil || p.Instance != e.Instance || p.Owner < 0 || p.Owner >= e.N || p.Round != r || !e.Host.Valid(p.Value) || !e.Host.VerifyAuthor(p.Owner, []byte(proposalDigest(p)), p.Auth) {
		return false
	}
	if r == 0 {
		return p.Parent == nil
	}
	return e.validQC(p.Parent, r-1, 1) && p.Parent.ValueHash == valueHash(p.Value)
}

func (e *Engine) safe(p *Proposal, r uint64) bool {
	if !e.proposalValid(p, r) {
		return false
	}
	if r == 0 || e.parent2 == nil {
		return true
	}
	return !higher(e.parent2.Owner, p.Parent.Owner, e.previousSeed)
}

// Receive processes one authenticated event; callers serialize all operations.
func (e *Engine) Receive(from int, m Message) {
	if e.stopped || from < 0 || from >= e.N {
		return
	}
	if m.Kind == "request" {
		if p := e.proposals[m.Digest]; p != nil {
			e.Host.Send(from, Message{Kind: "response", Round: p.Round, Digest: m.Digest, Proposal: p})
		}
		return
	}
	if m.Kind == "response" {
		if proposalDigest(m.Proposal) == m.Digest && e.proposalValid(m.Proposal, m.Round) {
			e.proposals[m.Digest] = m.Proposal
			delete(e.at(m.Round).requests, m.Digest)
			e.retry(e.Round)
			e.drive()
		}
		return
	}
	// Algorithm 2 line 14 stops unfinished CBC voting. A late authenticated
	// proposal can still satisfy GetProposalByHash, including for an old round.
	// Cache it without echoing it or adding it to the frozen CBC value set.
	if m.Kind == "value" && m.Phase == 1 && m.Round <= e.Round &&
		(m.Round < e.Round || len(e.at(e.Round).seed) > 0) {
		if m.Owner == from && m.Proposal != nil && m.Proposal.Owner == from && e.proposalValid(m.Proposal, m.Round) {
			d := proposalDigest(m.Proposal)
			e.proposals[d] = m.Proposal
			delete(e.at(m.Round).requests, d)
			e.retry(e.Round)
			e.drive()
		}
		return
	}
	if m.Round < e.Round {
		return
	}
	if m.Round > e.Round {
		s := e.at(m.Round)
		s.pending = append(s.pending, incoming{from, m})
		return
	}
	e.apply(from, m)
	e.drive()
}

func (e *Engine) apply(from int, m Message) {
	s := e.at(e.Round)
	switch m.Kind {
	case "value":
		if from != m.Owner || m.Phase < 1 || m.Phase > 3 || len(s.seed) > 0 {
			return
		}
		var p *Proposal
		var d string
		if m.Phase == 1 {
			if !e.safe(m.Proposal, e.Round) || m.Proposal.Owner != from {
				return
			}
			p = m.Proposal
			d = proposalDigest(p)
			e.proposals[d] = p
		} else {
			c := m.Certificate
			if !e.validQC(c, e.Round, m.Phase-1) || c.Owner != from {
				return
			}
			if !e.fetch(from, e.Round, c.Digest) {
				s.pending = append(s.pending, incoming{from, m})
				return
			}
			p = e.proposals[c.Digest]
			d = c.Digest
			if c.ValueHash != valueHash(p.Value) || !e.safe(p, e.Round) {
				return
			}
			s.qc[m.Phase-2][from] = c
		}
		if old := s.values[from]; old != "" && old != d {
			return
		}
		s.values[from] = d
		i := m.Phase - 1
		if old := s.echoed[i][from]; old != "" {
			return
		}
		s.echoed[i][from] = d
		c := &Certificate{Round: e.Round, Owner: from, Phase: m.Phase, Digest: d, ValueHash: valueHash(p.Value)}
		e.Host.Send(from, Message{Kind: "echo", Round: e.Round, Owner: from, Phase: m.Phase, Digest: d, Share: e.Host.Sign(e.statement(c))})
	case "echo":
		if s.own == nil || len(s.seed) > 0 || m.Owner != e.ID || m.Phase != s.phase || m.Phase < 1 || m.Phase > 3 || m.Digest != s.digest {
			return
		}
		c := &Certificate{Round: e.Round, Owner: e.ID, Phase: m.Phase, Digest: s.digest, ValueHash: valueHash(s.own.Value)}
		if _, ok := s.votes[m.Phase-1][from]; ok {
			return
		}
		if !e.Host.VerifyPartial(from, e.statement(c), m.Share) {
			return
		}
		s.votes[m.Phase-1][from] = bytes.Clone(m.Share)
		if len(s.votes[m.Phase-1]) < e.Q {
			return
		}
		sig, err := e.Host.Combine(s.votes[m.Phase-1], e.statement(c))
		if err != nil || !e.Host.Verify(e.statement(c), sig) {
			e.Host.Count("qc_errors")
			return
		}
		c.Signature = sig
		e.Host.Count(fmt.Sprintf("qc%d", m.Phase))
		s.phase++
		if m.Phase < 3 {
			e.broadcast(Message{Kind: "value", Round: e.Round, Owner: e.ID, Phase: m.Phase + 1, Certificate: c})
		} else {
			e.broadcast(Message{Kind: "finish", Round: e.Round, Certificate: c})
		}
	case "finish":
		c := m.Certificate
		if !e.validQC(c, e.Round, 3) || c.Owner != from {
			return
		}
		s.qc[2][from] = c
	case "coin":
		if _, ok := s.coinShares[from]; ok {
			return
		}
		if !e.Host.VerifyPartial(from, e.coinStatement(e.Round), m.Share) {
			return
		}
		s.coinShares[from] = bytes.Clone(m.Share)
	case "best":
		if m.Best == nil || (m.Best.V != "" && (len(m.Best.V) != 64 || m.Best.Owner < 0 || m.Best.Owner >= e.N)) {
			return
		}
		for i, c := range m.Best.Q {
			if c != nil && !e.validQC(c, e.Round, i+1) {
				return
			}
		}
		if _, ok := s.best[from]; !ok {
			s.best[from] = m.Best
		}
	}
}

func (e *Engine) retry(r uint64) {
	s := e.at(r)
	pending := s.pending
	s.pending = nil
	for _, p := range pending {
		e.apply(p.from, p.msg)
	}
}
