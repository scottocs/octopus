package octopus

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

// broadcastBlock initiates the broadcast phase for a block
func (n *Node) broadcastBlock(k uint64, i uint64) {
	block := n.NewBlock(k, i)
	data, err := utils.Encode(block)
	if err != nil {
		n.Logger.Error("fail to encode the block", "error", err)
		return
	}

	// Get or create CBC instance for this block height (listener auto-started)
	cbcInst := n.getOrCreateCBCInstance(k)

	if err = cbcInst.BroadcastVALMsg(n.PrivateKey, uint64(n.NodeNum)*k+i, data); err != nil {
		n.Logger.Error("fail to broadcast VALMsg for block", "k", k, "i", i, "error", err)
		return
	}

	n.Lock.Lock()
	if _, ok := n.pendingBlocks[k]; !ok {
		n.pendingBlocks[k] = make(map[uint64]*Block)
	}
	n.pendingBlocks[k][i] = block
	n.Lock.Unlock()

	// Record broadcast start time (block creation time is already in block.Timestamp)
	dataSN := uint64(n.NodeNum)*k + i
	n.stats.SetBroadcastStartTime(dataSN, block.Timestamp)
}

// sendPullRequest sends a pull request to a specific target node
func (n *Node) sendPullRequest(k, i uint64, target string) error {
	msg := PullRequestMsg{
		Sender:     n.Name,
		ProposerID: i,
		Epoch:      k,
	}
	return n.sendMessage(msg, PullRequestTag, target)
}

// sendPullResponse sends a pull response to a specific target node
func (n *Node) sendPullResponse(msg *PullResponseMsg, target string) error {
	return n.sendMessage(*msg, PullResponseTag, target)
}

// broadcastPullRequest broadcasts a pull request to all nodes
func (n *Node) broadcastPullRequest(k, i uint64) error {
	msg := PullRequestMsg{
		Sender:     n.Name,
		ProposerID: i,
		Epoch:      k,
	}
	return n.broadcastMessage(msg, PullRequestTag)
}
