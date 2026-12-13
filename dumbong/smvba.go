package dumbong

func (n *Node) payloadPrunedLocked(proposerID, slot uint64) bool {
	ordered := n.orderedIndices[proposerID]
	return ordered > n.payloadRetention && slot <= ordered-n.payloadRetention
}

// pruneCommittedPayloadsLocked bounds the PULL cache by retaining only the
// most recent committed slots for each proposer. The caller holds broadcastLock.
func (n *Node) pruneCommittedPayloadsLocked() {
	for proposerID, slots := range n.fixedTX {
		for slot := range slots {
			if n.payloadPrunedLocked(proposerID, slot) {
				delete(slots, slot)
			}
		}
	}
	for slot, blocks := range n.receivedBlocks {
		for proposerID := range blocks {
			if n.payloadPrunedLocked(proposerID, slot) {
				delete(blocks, proposerID)
			}
		}
		if len(blocks) == 0 {
			delete(n.receivedBlocks, slot)
		}
	}
}
