package dumbong

func (n *Node) payloadPrunedLocked(proposerID, slot uint64) bool {
	ordered := n.orderedIndices[proposerID]
	return ordered > n.payloadRetention && slot <= ordered-n.payloadRetention
}

// Cache only signed proposals already retained in the recovery archive.
// Both locally created and accepted blocks are immutable after publication.
// Each row also stays bounded when broadcast runs ahead of agreement.
func (n *Node) rememberProposalLocked(p signedProposal) {
	pid, slot := p.Block.ProposerID, p.Block.Epoch
	if n.payloadRetention == 0 || n.payloadPrunedLocked(pid, slot) {
		return
	}
	row := n.recentProposals[pid]
	if row == nil {
		row = make([]signedProposal, n.payloadRetention)
		n.recentProposals[pid] = row
	}
	i := slot % uint64(len(row))
	if old := row[i].Block; old != nil && old.Epoch >= slot {
		return // A late or conflicting proposal must not displace a newer entry.
	}
	row[i] = p
}

func (n *Node) recentProposalLocked(pid, slot uint64) signedProposal {
	row := n.recentProposals[pid]
	if len(row) > 0 {
		p := row[slot%uint64(len(row))]
		if p.Block != nil && p.Block.Epoch == slot && p.Block.ProposerID == pid {
			return p
		}
	}
	return signedProposal{}
}

// Forget old decoded payloads only. Peers can still request their archived copies.
func (n *Node) pruneCommittedPayloadsLocked() {
	for proposerID, slots := range n.fixedTX {
		for slot := range slots {
			if n.payloadPrunedLocked(proposerID, slot) {
				delete(slots, slot)
			}
		}
	}
	for pid, row := range n.recentProposals {
		for i, p := range row {
			if p.Block != nil && n.payloadPrunedLocked(pid, p.Block.Epoch) {
				row[i] = signedProposal{}
			}
		}
	}
	if n.safety != nil {
		n.safety.pruneVerifiedLocked()
	}
}
