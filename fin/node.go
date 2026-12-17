// Package fin implements FIN (CCS 2023), Sections 5.5 and 6: CT RBC for
// payloads, predicate-gated WRBC for completion bitmaps, Election and Pisa RABA.
// Signature-free refers to agreement certificates; authenticated wire messages
// and the common-coin implementation use the framework's crypto backend.
package fin

import (
	"fmt"
	"time"

	"octopus/broadcast_primitive/pisa"
	"octopus/common/replica"
	"octopus/config"
)

type Node struct {
	*replica.Runtime
	epoch  uint64
	epochs map[uint64]*epoch
	raba   *pisa.Engine
}

func NewNode(c *config.Config) *Node {
	n := &Node{Runtime: replica.New(c, "FIN"), epochs: map[uint64]*epoch{}}
	n.raba = pisa.New(n.NodeNum, n.GetFaultyNum(), n.QuorumNum, rabaHost{n})
	return n
}

func (n *Node) Start() { n.Runtime.Start(n.handle, n.tick, n.begin) }

type rabaHost struct{ n *Node }

func (h rabaHost) Coin(id string) ([]byte, bool) { return h.n.Runtime.Coin(id) }

func (h rabaHost) Decide(id string, v int) {
	var ep, view uint64
	if _, err := fmt.Sscanf(id, "fin/%d/%d", &ep, &view); err != nil {
		return
	}
	s := h.n.at(ep)
	if s.view == view {
		s.decision = &v
		h.n.Count("raba_decisions", 1)
		h.n.Count(fmt.Sprintf("raba_decided_%d", v), 1)
	}
}

func (n *Node) tick() {
	n.raba.Poll() // Keep decided instances live until a FINISH quorum is seen.
	if n.epoch >= uint64(n.Conf.Round) {
		return
	}
	s := n.at(n.epoch)
	if !s.proposed && len(s.payload) >= n.QuorumNum {
		s.proposed = true
		s.agreement = time.Now().UnixNano()
		bitmap := make([]bool, n.NodeNum)
		for i := range bitmap {
			bitmap[i] = s.payload[uint64(i)] != nil
		}
		n.Broadcast(replica.Message{Kind: "wr", Epoch: n.epoch, Body: replica.Pack(broadcast{Proposer: n.Index, Phase: "send", Bitmap: bitmap})})
	}
	complete := 0
	for _, w := range s.wrbc {
		if w.output != "" {
			complete++
		}
	}
	if !s.elected && complete >= n.QuorumNum && len(s.replies) >= n.QuorumNum {
		raw, ok := n.Coin(fmt.Sprintf("election/%d/%d", n.epoch, s.view))
		if ok {
			s.leader = replica.CoinIndex(raw, n.NodeNum)
			s.elected = true
			n.Count("elections", 1)
		}
	}
	id := fmt.Sprintf("fin/%d/%d", n.epoch, s.view)
	if s.elected {
		w := n.weakAt(s, uint64(s.leader))
		if !s.started {
			s.started = true
			v := 0
			if w.output != "" {
				v = 1
			}
			n.raba.Start(id, v, true)
		} else if w.output != "" {
			n.raba.Repropose(id)
		}
	}
	n.raba.Poll()
	// A future-view FINISH quorum can arrive before this replica advances its
	// election view. The callback then deliberately ignores that future result,
	// but the RABA engine retains it. Adopt it when the matching view is active.
	if s.elected && s.decision == nil {
		if value, ready := n.raba.Decided(id); ready {
			(rabaHost{n}).Decide(id, value)
		}
	}
	if s.decision == nil {
		return
	}
	if !s.elected {
		return
	}
	if *s.decision == 0 {
		s.view++
		s.elected = false
		s.started = false
		s.decision = nil
		return
	}
	w := n.weakAt(s, uint64(s.leader))
	if w.output == "" {
		return
	}
	if len(w.value) == 0 || replica.Hash(w.value) != w.output {
		return
	}
	if !n.validBitmap(s, w.value) {
		return
	}
	// Fig. 5 retrieval: a holder relays the selected value, not a signed QC.
	n.Broadcast(replica.Message{Kind: "wr", Epoch: n.epoch, Body: replica.Pack(broadcast{Proposer: uint64(s.leader), Phase: "value", Bitmap: w.value})})
	for p, selected := range w.value {
		if selected {
			n.CommitBlock(s.payload[uint64(p)], s.certified[uint64(p)], s.agreement, "acs")
		}
	}
	for _, blk := range s.payload {
		if blk != nil {
			blk.Transactions = nil
		}
	}
	n.Count("acs_epochs", 1)
	n.raba.Release(id)
	// Keep serving older RBC/WRBC instances: a fast quorum may finish an epoch
	// before another correct replica has delivered a different candidate WRBC.
	// The finite benchmark bounds retention by the configured epoch count.
	n.epoch++
	if n.epoch == uint64(n.Conf.Round) {
		n.Complete()
	} else {
		n.begin()
	}
}
