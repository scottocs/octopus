package octopus

import (
	"sort"
	"strconv"

	"octopus/broadcast_primitive/cbc"
	primitiveutils "octopus/broadcast_primitive/utils"
	"octopus/common/network"
	"octopus/conn"
	"octopus/sign"
)

// sendMessage is a helper function to send a message to a specific node
func (n *Node) sendMessage(msg interface{}, msgTag uint8, target string) error {
	return network.SendMessage(msg, msgTag, target, n.PrivateKey, n.ClusterAddr, n.ClusterPort, n.Trans)
}

// octopusVALTargets returns active remote peers in a stable, round-robin order.
func (n *Node) octopusVALTargets(epoch uint64) []string {
	targets := make([]string, 0, len(n.ClusterAddr)-1)
	for name := range n.ClusterAddr {
		if name != n.Name {
			targets = append(targets, name)
		}
	}
	sort.Slice(targets, func(i, j int) bool {
		return n.ClusterIndex[targets[i]] < n.ClusterIndex[targets[j]]
	})
	if len(targets) == 0 {
		return targets
	}
	offset := int(epoch % uint64(len(targets)))
	return append(targets[offset:], targets[:offset]...)
}

// broadcastOctopusVAL performs a fair parallel fan-out without changing the
// shared CBC or transport implementations. The proposer CBC is primed locally
// before remote ECHOs can return, then one signed VAL is sent to each peer.
func (n *Node) broadcastOctopusVAL(cbcInst *cbc.ConsistentBroadcaster, epoch, dataSN uint64, data []byte) error {
	val := cbc.VALMsg{
		Cbcname:  "Octopus-r" + strconv.FormatUint(epoch, 10) + "-cbc-" + n.Name,
		Proposer: n.Name,
		DataSN:   dataSN,
		Data:     data,
	}
	payload, err := primitiveutils.EncodeBytes(val)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(n.PrivateKey, payload)

	// This is equivalent to receiving our own VAL, but avoids putting the large
	// payload through the loopback socket and guarantees the CBC cache exists
	// before any concurrently returning ECHO is handled.
	if err := cbcInst.HandleCBCValMsg(n.PrivateKey, &val); err != nil {
		return err
	}

	targets := n.octopusVALTargets(epoch)
	// Wait for a quorum of remote sends (QuorumNum-1 plus self) so a single slow
	// TCP link or silent fault cannot head-of-line block this proposer's next
	// column, while the remaining goroutines still finish sending in the background.
	waitFor := len(targets)
	if n.QuorumNum > 1 && n.QuorumNum-1 < waitFor {
		waitFor = n.QuorumNum - 1
	}
	done := make(chan struct{}, len(targets))
	for _, targetName := range targets {
		targetName := targetName
		go func() {
			defer func() { done <- struct{}{} }()
			target := n.ClusterAddr[targetName] + ":" + strconv.Itoa(n.ClusterPort[targetName])
			netConn, sendErr := n.Trans.GetConn(target)
			if sendErr != nil {
				n.Logger.Warn("Octopus VAL connection failed", "target", targetName, "DataSN", dataSN, "error", sendErr)
				return
			}
			if sendErr = conn.SendMsg(netConn, CBCValTag, val, sig); sendErr != nil {
				n.Logger.Warn("Octopus VAL send failed", "target", targetName, "DataSN", dataSN, "error", sendErr)
				_ = n.Trans.ReturnConn(netConn)
				return
			}
			_ = n.Trans.ReturnConn(netConn)
		}()
	}
	for i := 0; i < waitFor; i++ {
		<-done
	}
	return nil
}

// broadcastBlock initiates the broadcast phase for a block
func (n *Node) broadcastBlock(k uint64, i uint64) {
	block := n.NewBlock(k, i)
	data, err := encodeProposal(block)
	if err != nil {
		n.Logger.Error("fail to encode the block", "error", err)
		return
	}

	// Get or create CBC instance for this block height (listener auto-started)
	cbcInst := n.getOrCreateCBCInstance(k)
	dataSN := uint64(n.NodeNum)*k + i

	// The local VAL stays in CBC until its digest is certified, just like a remote VAL.
	n.stats.SetBroadcastStartTime(dataSN, block.Timestamp)
	n.Lock.Lock()
	n.rememberVALLocked(dataSN, block, data)
	n.Lock.Unlock()

	if err = n.broadcastOctopusVAL(cbcInst, k, dataSN, data); err != nil {
		n.Logger.Error("fail to broadcast VALMsg for block", "k", k, "i", i, "error", err)
		return
	}
}

// sendPullRequest sends a pull request to a specific target node
func (n *Node) sendPullRequest(k, i uint64, hash []byte, target string) error {
	msg := PullRequestMsg{
		DataHash:   hash,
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
