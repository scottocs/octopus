package octopus

import (
	"strconv"

	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
)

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
}

// send message to all nodes
func (n *Node) broadcast(msgType uint8, msg interface{}) error {
	msgAsBytes, err := utils.Encode(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(n.PrivateKey, msgAsBytes)
	for addrWithPort := range n.ClusterAddrWithPorts {
		netConn, err := n.Trans.GetConn(addrWithPort)
		if err != nil {
			return err
		}
		if err = conn.SendMsg(netConn, msgType, msg, sig); err != nil {
			return err
		}

		if err = n.Trans.ReturnConn(netConn); err != nil {
			return err
		}
	}
	return nil
}

// only send message to one node
func (n *Node) send(msgType uint8, msg interface{}, target string) error {
	msgAsBytes, err := utils.Encode(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(n.PrivateKey, msgAsBytes)
	addr := n.ClusterAddr[target]
	port := n.ClusterPort[target]
	addWithPort := addr + ":" + strconv.Itoa(port)
	netConn, err := n.Trans.GetConn(addWithPort)
	if err != nil {
		return err
	}
	if err = conn.SendMsg(netConn, msgType, msg, sig); err != nil {
		return err
	}
	if err = n.Trans.ReturnConn(netConn); err != nil {
		return err
	}
	return nil
}

// sendPullRequest sends a pull request to a specific target node
func (n *Node) sendPullRequest(k, i uint64, target string) error {
	msg := PullRequestMsg{
		Sender:     n.Name,
		ProposerID: i,
		Epoch:      k,
	}
	return n.send(PullRequestTag, msg, target)
}

// sendPullResponse sends a pull response to a specific target node
func (n *Node) sendPullResponse(msg *PullResponseMsg, target string) error {
	return n.send(PullResponseTag, *msg, target)
}

// broadcastPullRequest sends a pull request to all nodes
func (n *Node) broadcastPullRequest(k, i uint64) error {
	msg := PullRequestMsg{
		Sender:     n.Name,
		ProposerID: i,
		Epoch:      k,
	}
	return n.broadcast(PullRequestTag, msg)
}
