package dumbong

import (
	"fmt"

	"github.com/scottocs/octopus/common/network"
)

// broadcastMessage is a helper function to broadcast a message to all nodes
func (n *Node) broadcastMessage(msg interface{}, msgTag uint8) error {
	return network.BroadcastMessage(msg, msgTag, n.PrivateKey, n.ClusterAddr, n.ClusterPort, n.Trans)
}

// broadcastProposal broadcasts a block proposal with previous threshold signature
func (n *Node) broadcastProposal(block *Block, prevThresholdSig []byte) error {
	// Record broadcast start time
	dataSN := block.Epoch*uint64(n.NodeNum) + block.ProposerID
	n.stats.SetBroadcastStartTime(dataSN, block.Timestamp)

	msg := &BroadcastProposalMsg{
		Proposer:         n.Name,
		Epoch:            block.Epoch,
		Block:            block,
		PrevThresholdSig: prevThresholdSig,
	}

	n.broadcastLock.Lock()
	if _, exists := n.receivedBlocks[block.Epoch]; !exists {
		n.receivedBlocks[block.Epoch] = make(map[uint64]*Block)
	}
	n.receivedBlocks[block.Epoch][block.ProposerID] = block
	n.broadcastLock.Unlock()

	return n.broadcastMessage(msg, BroadcastProposalTag)
}

// sendVoteToProposer sends a vote with threshold signature share to the proposer only
func (n *Node) sendVoteToProposer(Epoch uint64, proposerID uint64, sigShare []byte) error {
	msg := &BroadcastVoteMsg{
		Proposer:   n.Name,
		Epoch:      Epoch,
		ProposerID: proposerID,
		SigShare:   sigShare,
	}
	// Get proposer name from cluster index
	var proposerName string
	for name, idx := range n.ClusterIndex {
		if idx == proposerID {
			proposerName = name
			break
		}
	}
	return network.SendMessage(msg, BroadcastVoteTag, proposerName, n.PrivateKey, n.ClusterAddr, n.ClusterPort, n.Trans)
}

// ============================================================================
// Pull Message Sending
// ============================================================================

// broadcastPullRequest broadcasts a pull request to all nodes
func (n *Node) broadcastPullRequest(Epoch, proposerID uint64) error {
	msg := PullRequestMsg{
		Sender:     n.Name,
		ProposerID: proposerID,
		Epoch:      Epoch,
	}
	return n.broadcastMessage(msg, PullRequestTag)
}

// sendPullRequestToProposer requests a missing payload from its correct
// proposer. The experiment fault model is silent crash-only, so a certificate
// with progress for proposerID implies that proposer is provisioned.
func (n *Node) sendPullRequestToProposer(Epoch, proposerID uint64) error {
	msg := PullRequestMsg{
		Sender:     n.Name,
		ProposerID: proposerID,
		Epoch:      Epoch,
	}
	proposer, ok := n.ClusterName[proposerID]
	if !ok {
		return fmt.Errorf("unknown proposer ID %d", proposerID)
	}
	return network.SendMessage(msg, PullRequestTag, proposer, n.PrivateKey, n.ClusterAddr, n.ClusterPort, n.Trans)
}

// sendPullResponse sends a pull response to a specific target node
func (n *Node) sendPullResponse(msg *PullResponseMsg, target string) error {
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

// broadcastCallHelpMsg broadcasts a CALLHELP message to all nodes
func (n *Node) broadcastCallHelpMsg(msg *CALLHELPMsg) error {
	return n.broadcastMessage(msg, CALLHELPTag)
}

// broadcastHelpMsg broadcasts a HELP message to all nodes
func (n *Node) broadcastHelpMsg(msg *HELPMsg) error {
	return n.broadcastMessage(msg, HELPTag)
}
