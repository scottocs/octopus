package dumbong

import (
	"strconv"

	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
)

// ============================================================================
// Common Message Sending Utility
// ============================================================================

// broadcastMessage is a helper function to broadcast a message to all nodes
func (n *Node) broadcastMessage(msg interface{}, msgTag uint8) error {
	payload, err := utils.Encode(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(n.PrivateKey, payload)

	for name, addr := range n.ClusterAddr {
		port := n.ClusterPort[name]
		target := addr + ":" + strconv.Itoa(port)
		netConn, err := n.Trans.GetConn(target)
		if err != nil {
			return err
		}
		if err := conn.SendMsg(netConn, msgTag, msg, sig); err != nil {
			_ = n.Trans.ReturnConn(netConn)
			return err
		}
		_ = n.Trans.ReturnConn(netConn)
	}
	return nil
}

// ============================================================================
// Broadcast Process Message Sending
// ============================================================================

// broadcastProposal broadcasts a block proposal with previous threshold signature
func (n *Node) broadcastProposal(block *Block, prevThresholdSig []byte) error {
	msg := &BroadcastProposalMsg{
		Proposer:         n.Name,
		Epoch:            block.Epoch,
		Block:            block,
		PrevThresholdSig: prevThresholdSig,
	}
	return n.broadcastMessage(msg, BroadcastProposalTag)
}

// broadcastVote broadcasts a vote with threshold signature share for a block
func (n *Node) broadcastVote(Epoch uint64, proposerID uint64, sigShare []byte) error {
	msg := &BroadcastVoteMsg{
		Proposer:   n.Name,
		Epoch:      Epoch,
		ProposerID: proposerID,
		SigShare:   sigShare,
	}
	return n.broadcastMessage(msg, BroadcastVoteTag)
}

// ============================================================================
// SMVBA Message Sending
// ============================================================================

// broadcastFinishMsg broadcasts a FINISH message to all nodes
func (n *Node) broadcastFinishMsg(msg *FINISHMsg) error {
	return n.broadcastMessage(msg, SMVBA_FINISHTag)
}

// broadcastDoneMsg broadcasts a DONE message to all nodes
func (n *Node) broadcastDoneMsg(msg *DONEMsg) error {
	return n.broadcastMessage(msg, SMVBA_DONETag)
}

// broadcastPreVoteMsg broadcasts a PREVOTE message to all nodes
func (n *Node) broadcastPreVoteMsg(msg *PREVOTEMsg) error {
	return n.broadcastMessage(msg, SMVBA_PREVOTETag)
}

// broadcastVoteMsg broadcasts a VOTE message to all nodes
func (n *Node) broadcastVoteMsg(msg *VOTEMsg) error {
	return n.broadcastMessage(msg, SMVBA_VOTETag)
}

// broadcastHaltMsg broadcasts a HALT message to all nodes
func (n *Node) broadcastHaltMsg(msg *HALTMsg) error {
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
