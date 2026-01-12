package sdumbo

import (
	"github.com/scottocs/octopus/common/network"
	"github.com/scottocs/octopus/common/utils"
)

// broadcastMessage is a helper function to broadcast a message to all nodes
func (n *Node) broadcastMessage(msg interface{}, msgTag uint8) error {
	return network.BroadcastMessage(msg, msgTag, n.PrivateKey, n.ClusterAddr, n.ClusterPort, n.Trans)
}

// sendMessage is a helper function to send a message to a specific node
func (n *Node) sendMessage(msg interface{}, msgTag uint8, target string) error {
	return network.SendMessage(msg, msgTag, target, n.PrivateKey, n.ClusterAddr, n.ClusterPort, n.Trans)
}

// broadcastBlock initiates the broadcast phase for an epoch
func (n *Node) broadcastBlock(epoch uint64, nodeIndex uint64) {
	// Create new block
	block := n.NewBlock(epoch)

	// Encode block
	data, err := utils.Encode(block)
	if err != nil {
		n.Logger.Error("failed to encode block", "epoch", epoch, "error", err)
		return
	}

	// Calculate unique data sequence number for this block
	dataSN := epoch*uint64(n.NodeNum) + nodeIndex

	// Record broadcast start time
	n.Lock.Lock()
	n.stats.BroadcastStartTimes[dataSN] = block.Timestamp
	n.Lock.Unlock()

	// Get or create PB instance for this epoch
	pbInst := n.getOrCreatePBInstance(epoch)

	// Broadcast using provable broadcast
	if err := pbInst.BroadcastVALMsg(n.PrivateKey, dataSN, data, nil); err != nil {
		n.Logger.Error("failed to broadcast block", "epoch", epoch, "error", err)
		return
	}
}

// broadcastFinalMsg broadcasts a FINAL message to all nodes
func (n *Node) broadcastFinalMsg(msg *FINALMsg) error {
	return n.broadcastMessage(msg, FINALTAG)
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

// sendHelpMsg sends a HELP message to a specific node
func (n *Node) sendHelpMsg(target string, msg *HELPMsg) error {
	return n.sendMessage(msg, HELPTag, target)
}
