package dumbong

import (
	"bytes"
	"errors"
	"fmt"
	"octopus/common/control"
	"octopus/sign"

	"octopus/common/network"
)

// broadcastMessage is a helper function to broadcast a message to all nodes
func (n *Node) broadcastMessage(msg interface{}, msgTag uint8) error {
	if n.safety != nil && n.safety.send != nil {
		for to := range n.ClusterAddr {
			n.safety.send(to, msgTag, msg)
		}
		return nil
	}
	if n.Trans == nil {
		return fmt.Errorf("transport not started")
	}
	if n.agreementTransport != nil && (msgTag == TockOwlControlTag || msgTag == MeasurementDoneTag || msgTag >= SMVBA_LE_SHARETag && msgTag <= SMVBA_HALTTag) {
		err := n.agreementTransport.Broadcast(msgTag, msg)
		if !errors.Is(err, control.ErrItemTooLarge) {
			return err
		}
		// Large certificate vectors keep ordinary per-message authentication rather
		// than being silently dropped by the bounded coalescing frame format.
	}
	return network.BroadcastMessageParallel(msg, msgTag, n.PrivateKey, n.ClusterAddr, n.ClusterPort, n.Trans)
}

// broadcastProposal broadcasts a block proposal with previous threshold signature
func (n *Node) broadcastProposal(block *Block, prev []byte) error {
	block.PrevThresholdSig = bytes.Clone(prev)
	enc, err := encodeProposal(block)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(n.PrivateKey, enc.AuthorMsg)
	if err := n.safety.storeEncoded(enc, sig); err != nil {
		return err
	}
	p := signedProposal{block, sig}
	verifiedLocal := n.validProposalBody(block)
	digest := bytes.Clone(enc.Digest[:])
	n.broadcastLock.Lock()
	n.rememberProposalLocked(p)
	if verifiedLocal {
		n.safety.recordVerifiedLocked(enc.Digest, makeVerifiedMeta(p))
	}
	// The previous slot already has its QC and its digest is in this block.
	delete(n.safety.ownDigests, block.Epoch-1)
	n.safety.ownDigests[block.Epoch] = digest
	n.broadcastLock.Unlock()
	n.stats.SetBroadcastStartTime(block.Epoch*uint64(n.NodeNum)+n.Index, block.Timestamp)
	return n.broadcastMessage(&BroadcastProposalMsg{Proposer: n.Name, Epoch: block.Epoch, Block: block, PrevThresholdSig: prev, AuthorSignature: sig}, BroadcastProposalTag)
}

func (n *Node) sendAsync(to string, msg interface{}, tag uint8) {
	if n.safety != nil && n.safety.send != nil {
		n.safety.send(to, tag, msg)
		return
	}
	go func() { _ = network.SendMessage(msg, tag, to, n.PrivateKey, n.ClusterAddr, n.ClusterPort, n.Trans) }()
}

// sendVoteToProposer sends a vote with threshold signature share to the proposer only
func (n *Node) sendVoteToProposer(epoch, pid uint64, share []byte) error {
	to, known := n.ClusterName[pid]
	if !known {
		return fmt.Errorf("unknown proposer")
	}
	msg := &BroadcastVoteMsg{Proposer: n.Name, Epoch: epoch, ProposerID: pid, SigShare: share}
	if n.safety != nil && n.safety.send != nil {
		n.safety.send(to, BroadcastVoteTag, msg)
		return nil
	}
	if n.Trans == nil {
		return fmt.Errorf("transport not started")
	}
	return network.SendMessage(msg, BroadcastVoteTag, to, n.PrivateKey, n.ClusterAddr, n.ClusterPort, n.Trans)
}

// ============================================================================
// Pull Message Sending
// ============================================================================

// sendPullResponse sends a pull response to a specific target node
func (n *Node) sendPullResponse(msg *PullResponseMsg, target string) error {
	if n.safety != nil && n.safety.send != nil {
		n.safety.send(target, PullResponseTag, msg)
		return nil
	}
	return network.SendMessage(*msg, PullResponseTag, target, n.PrivateKey, n.ClusterAddr, n.ClusterPort, n.Trans)
}

// ============================================================================
// SMVBA Message Sending
// ============================================================================

// broadcastFinishMsg broadcasts a FINISH message to all nodes
func (n *Node) broadcastFinishMsg(msg *FINISHMsg) error {
	if n.isMVBARetired(msg.ID) {
		return nil
	}
	return n.broadcastMessage(msg, SMVBA_FINISHTag)
}

// broadcastDoneMsg broadcasts a DONE message to all nodes
func (n *Node) broadcastDoneMsg(msg *DONEMsg) error {
	if n.isMVBARetired(msg.ID) {
		return nil
	}
	return n.broadcastMessage(msg, SMVBA_DONETag)
}

// broadcastPreVoteMsg broadcasts a PREVOTE message to all nodes
func (n *Node) broadcastPreVoteMsg(msg *PREVOTEMsg) error {
	if n.isMVBARetired(msg.ID) {
		return nil
	}
	return n.broadcastMessage(msg, SMVBA_PREVOTETag)
}

// broadcastVoteMsg broadcasts a VOTE message to all nodes
func (n *Node) broadcastVoteMsg(msg *VOTEMsg) error {
	if n.isMVBARetired(msg.ID) {
		return nil
	}
	return n.broadcastMessage(msg, SMVBA_VOTETag)
}

// broadcastHaltMsg broadcasts a HALT message to all nodes
func (n *Node) broadcastHaltMsg(msg *HALTMsg) error {
	if n.isMVBARetired(msg.ID) {
		return nil
	}
	return n.broadcastMessage(msg, SMVBA_HALTTag)
}
