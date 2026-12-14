package aleabft

import (
	"strconv"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/aba"
)

type agreementMessage struct {
	round uint64
	body  any
}

// A single event loop owns the window. At most one head per proposer can
// have a speculative input: its successor depends on the preceding decision.
type agreement struct {
	n                   *Node
	broadcast           func(uint8, any) error
	current             uint64
	stallLimit, retryAt time.Time
	rounds              map[uint64]*agreementRound
	early               map[uint64][]any // authenticated messages received before local input
}

type agreementRound struct {
	id, proposer, slot uint64
	input              bool
	start              int64
	init, finish       votes
	finishSent         bool
	decided, value     bool // local output may precede termination
	done, gapRequested bool
	pending            []any // normal ABA traffic waiting for this round's turn
	core               *aba.AsynchronousBinaryAgreement
}

// Only the first vote of each authenticated member counts.
type votes struct {
	from map[string]bool
	ones int
}

func (v *votes) add(sender string, value bool) int {
	if _, seen := v.from[sender]; seen {
		return 0
	}
	if v.from == nil {
		v.from = make(map[string]bool)
	}
	v.from[sender] = value
	if value {
		v.ones++
		return v.ones
	}
	return len(v.from) - v.ones
}

func abaName(round uint64, sender string) string {
	return "Alea-r" + strconv.FormatUint(round, 10) + "-aba-" + sender
}

func newAgreement(n *Node, broadcast func(uint8, any) error) *agreement {
	return &agreement{n: n, broadcast: broadcast, rounds: make(map[uint64]*agreementRound), early: make(map[uint64][]any)}
}

func (a *agreement) run() {
	timer := time.NewTimer(0)
	defer timer.Stop()
	a.scanHeads()
	a.advance()
	for a.current < a.n.agreementRoundCount() || len(a.rounds) != 0 {
		var wake <-chan time.Time
		if !a.retryAt.IsZero() {
			timer.Reset(time.Until(a.retryAt))
			wake = timer.C
		}
		select {
		case <-wake:
		case msg := <-a.n.abaInbox:
			a.receive(msg.round, msg.body)
		case <-a.n.queueReady:
			a.scanHeads()
		}
		a.advance()
	}
}

// Notifications coalesce. Recheck the next N heads, never binding a future
// round to 0 just because its VCBC has not completed yet.
func (a *agreement) scanHeads() {
	end := min(a.current+uint64(a.n.NodeNum), a.n.agreementRoundCount())
	for id := a.current; id < end; id++ {
		a.input(id)
	}
}

func (a *agreement) input(id uint64) {
	if a.rounds[id] != nil {
		return
	}
	n := a.n
	proposer := n.selectProposer(id)
	slot, present := n.queues.HeadStatus(proposer)
	if !present && (id != a.current || a.deferZero(proposer, slot, time.Now())) {
		return
	}
	if id == a.current {
		a.stallLimit, a.retryAt = time.Time{}, time.Time{}
	}
	r := &agreementRound{id: id, proposer: proposer, slot: slot, input: present, start: time.Now().UnixNano()}
	a.rounds[id] = r
	a.send(ABA_INITTag, aba.INITMsg{Abaname: abaName(id, n.Name), Sender: n.Name, Start: id, End: id, Value: present})
	for _, msg := range a.early[id] {
		a.receive(id, msg)
	}
	delete(a.early, id)
}

func (a *agreement) send(tag uint8, msg any) {
	if err := a.broadcast(tag, msg); err != nil {
		a.n.Logger.Error("failed to broadcast agreement message", "tag", tag, "error", err)
	}
}

func (a *agreement) sendFinish(r *agreementRound, value bool) {
	if r.finishSent {
		return
	}
	r.finishSent = true
	a.send(ABA_FINISHTag, aba.FINISHMsg{
		Abaname: abaName(r.id, a.n.Name), Sender: a.n.Name, Start: r.id, End: r.id, Value: value,
	})
}

func (a *agreement) receive(id uint64, msg any) {
	r := a.rounds[id]
	if r == nil {
		if id >= a.current && id < a.n.agreementRoundCount() {
			a.early[id] = append(a.early[id], msg)
		}
		return
	}
	if r.done {
		return
	}
	switch m := msg.(type) {
	case aba.INITMsg:
		count := r.init.add(m.Sender, m.Value)
		if count == 0 {
			return
		}
		if count == a.n.NodeNum && !r.decided {
			r.decided, r.value = true, m.Value
			a.sendFinish(r, m.Value)
		}
		if r.core != nil {
			r.initialVote(m.Sender, m.Value)
		}
	case aba.FINISHMsg:
		count := r.finish.add(m.Sender, m.Value)
		if count >= a.n.GetFaultyNum()+1 {
			a.sendFinish(r, m.Value)
		}
		if count >= a.n.QuorumNum {
			r.decided, r.value, r.done = true, m.Value, true
			if r.core != nil {
				r.core.ReleaseInstance(id, id)
				r.core = nil
			}
			r.pending = nil
			if id < a.current {
				delete(a.rounds, id)
			}
		}
	default:
		if id > a.current {
			r.pending = append(r.pending, msg)
			return
		}
		// Even after a unanimous local output, lagging peers may need us
		// to participate until a matching FINISH quorum has formed.
		a.continueRound(r)
		r.handleCore(msg)
	}
}

// INIT doubles as the initial BVAL. No second input broadcast is needed
// when a speculative round becomes the current round.
func (r *agreementRound) initialVote(sender string, value bool) {
	r.core.HandleBVALMsg(&aba.BVALMsg{
		Abaname: abaName(r.id, sender), Sender: sender, Start: r.id, End: r.id, Round: 0, Value: value,
	})
}

func (a *agreement) continueRound(r *agreementRound) {
	if r.core != nil || r.done {
		return
	}
	r.core = a.n.newABA(r.id)
	r.core.SetBroadcaster(a.broadcast)
	r.core.ContinueFromINIT(r.id, r.id, r.input, func(value bool) { a.sendFinish(r, value) })
	for sender, value := range r.init.from {
		r.initialVote(sender, value)
	}
	for _, msg := range r.pending {
		r.handleCore(msg)
	}
	r.pending = nil
}

func (r *agreementRound) handleCore(msg any) {
	switch m := msg.(type) {
	case aba.BVALMsg:
		r.core.HandleBVALMsg(&m)
	case aba.AUXMsg:
		r.core.HandleAUXMsg(&m)
	case aba.CONFMsg:
		r.core.HandleCONFMsg(&m)
	case aba.COINSHAREMsg:
		r.core.HandleCOINShare(&m)
	}
}

func (a *agreement) advance() {
	n := a.n
	for a.current < n.agreementRoundCount() {
		a.input(a.current)
		r := a.rounds[a.current]
		if r == nil {
			return // waiting for VCBC progress or a bounded negative input
		}
		if !r.decided || len(r.pending) != 0 {
			a.continueRound(r)
		}
		if !r.decided || (r.value && !a.deliver(r)) {
			return
		}
		if r.done {
			delete(a.rounds, r.id)
		}
		a.current++
		// A zero decision leaves the same head eligible for the next turn.
		if next := r.id + uint64(n.NodeNum); next < n.agreementRoundCount() {
			a.input(next)
		}
	}
}

func (a *agreement) deliver(r *agreementRound) bool {
	n := a.n
	value, slot, present := n.queues.PeekHead(r.proposer)
	if !present || slot != r.slot {
		if !r.gapRequested {
			r.gapRequested = true
			_ = n.broadcastFillGap(r.proposer, r.slot)
		}
		return false
	}
	dataSN := slot*uint64(n.NodeNum) + r.proposer
	n.stats.SetAgreementStartTime(dataSN, r.start)
	n.Logger.Info("AC-DELIVER", "round", r.id, "proposer", r.proposer, "slot", slot, "dataSN", dataSN)
	n.rememberDeliveredRecovery(r.proposer, slot, value)
	n.queues.MarkHeadRemoved(r.proposer)
	n.queues.DequeueEverywhere(value)
	n.pruneRecovery(r.proposer, n.queues.HeadSlot(r.proposer))
	n.stats.SetFinalCommitTime(dataSN, time.Now().UnixNano())
	n.recordDelivery(dataSN, value)
	if r.proposer == n.Index {
		select {
		case n.broadcastWait <- struct{}{}:
		default:
		}
	}
	return true
}
