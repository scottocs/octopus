package tockowl

func (e *Engine) broadcast(m Message) {
	if e.Host.Broadcast != nil {
		e.Host.Broadcast(m)
		return
	}
	for i := 0; i < e.N; i++ {
		e.Host.Send(i, m)
	}
}

func (e *Engine) propose(p *Proposal) {
	s := e.at(e.Round)
	if s.own != nil {
		return
	}
	p.Instance = e.Instance
	p.Owner = e.ID
	p.Round = e.Round
	p.Auth = e.Host.Author([]byte(proposalDigest(p)))
	s.own = p
	s.digest = proposalDigest(p)
	s.phase = 1
	e.proposals[s.digest] = p
	e.broadcast(Message{Kind: "value", Round: e.Round, Owner: e.ID, Phase: 1, Proposal: p})
	e.Host.Count("cbc1_started")
}

func (e *Engine) fetch(from int, r uint64, d string) bool {
	if e.proposals[d] != nil {
		return true
	}
	s := e.at(e.Round)
	if _, requested := s.requests[d]; len(d) == 64 && !requested {
		s.requests[d] = (from + 1) % e.N
		e.Host.Send(from, Message{Kind: "request", Round: r, Digest: d})
	}
	return false
}

// RetryRequests is called by the host's data-recovery scheduler, serialized
// with Receive. Try one peer per outstanding digest per call, cycling through
// all peers. A missing or silent initial responder cannot strand recovery.
// This only fetches authenticated proposals; it never advances consensus on time.
func (e *Engine) RetryRequests() {
	if e.stopped {
		return
	}
	round := e.Round
	s := e.states[round]
	if s == nil {
		return
	}
	for d, peer := range s.requests {
		if e.proposals[d] != nil {
			delete(s.requests, d)
			continue
		}
		s.requests[d] = (peer + 1) % e.N
		e.Host.Send(peer, Message{Kind: "request", Round: round, Digest: d})
	}
}
