package sdumbo

import (
	"strconv"

	"github.com/scottocs/octopus/broadcast_primitive/utils"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
)

// broadcastBlock initiates the broadcast phase for an epoch
func (n *Node) broadcastBlock(epoch uint64, nodeIndex uint64) {
	// Create new block
	block := n.NewBlock(epoch)

	// Encode block
	data, err := encode(block)
	if err != nil {
		n.logger.Error("failed to encode block", "epoch", epoch, "error", err)
		return
	}

	// Calculate unique data sequence number for this block
	dataSN := epoch*uint64(n.nodeNum) + nodeIndex

	// Get or create PB instance for this epoch
	pbInst := n.getOrCreatePBInstance(epoch)

	// Broadcast using provable broadcast
	if err := pbInst.BroadcastVALMsg(n.privateKey, dataSN, data, nil); err != nil {
		n.logger.Error("failed to broadcast block", "epoch", epoch, "error", err)
		return
	}

	n.logger.Debug("broadcast block", "epoch", epoch, "dataSN", dataSN, "node", n.name)
}

// broadcastFinalMsg broadcasts a FINAL message to all nodes
func (n *Node) broadcastFinalMsg(msg *FINALMsg) error {
	payload, err := utils.EncodeBytes(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(n.privateKey, payload)

	for name, addr := range n.clusterAddr {
		port := n.clusterPort[name]
		target := addr + ":" + strconv.Itoa(port)
		netConn, err := n.trans.GetConn(target)
		if err != nil {
			return err
		}
		if err := conn.SendMsg(netConn, FINALTAG, msg, sig); err != nil {
			_ = n.trans.ReturnConn(netConn)
			return err
		}
		_ = n.trans.ReturnConn(netConn)
	}
	return nil
}

// broadcastFinishMsg broadcasts a FINISH message to all nodes
func (n *Node) broadcastFinishMsg(msg *FINISHMsg) error {
	payload, err := utils.EncodeBytes(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(n.privateKey, payload)

	for name, addr := range n.clusterAddr {
		port := n.clusterPort[name]
		target := addr + ":" + strconv.Itoa(port)
		netConn, err := n.trans.GetConn(target)
		if err != nil {
			return err
		}
		if err := conn.SendMsg(netConn, SMVBA_FINISHTag, msg, sig); err != nil {
			_ = n.trans.ReturnConn(netConn)
			return err
		}
		_ = n.trans.ReturnConn(netConn)
	}
	return nil
}

// broadcastDoneMsg broadcasts a DONE message to all nodes
func (n *Node) broadcastDoneMsg(msg *DONEMsg) error {
	payload, err := utils.EncodeBytes(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(n.privateKey, payload)

	for name, addr := range n.clusterAddr {
		port := n.clusterPort[name]
		target := addr + ":" + strconv.Itoa(port)
		netConn, err := n.trans.GetConn(target)
		if err != nil {
			return err
		}
		if err := conn.SendMsg(netConn, SMVBA_DONETag, msg, sig); err != nil {
			_ = n.trans.ReturnConn(netConn)
			return err
		}
		_ = n.trans.ReturnConn(netConn)
	}
	return nil
}

// broadcastPreVoteMsg broadcasts a PREVOTE message to all nodes
func (n *Node) broadcastPreVoteMsg(msg *PREVOTEMsg) error {
	payload, err := utils.EncodeBytes(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(n.privateKey, payload)

	for name, addr := range n.clusterAddr {
		port := n.clusterPort[name]
		target := addr + ":" + strconv.Itoa(port)
		netConn, err := n.trans.GetConn(target)
		if err != nil {
			return err
		}
		if err := conn.SendMsg(netConn, SMVBA_PREVOTETag, msg, sig); err != nil {
			_ = n.trans.ReturnConn(netConn)
			return err
		}
		_ = n.trans.ReturnConn(netConn)
	}
	return nil
}

// broadcastVoteMsg broadcasts a VOTE message to all nodes
func (n *Node) broadcastVoteMsg(msg *VOTEMsg) error {
	payload, err := utils.EncodeBytes(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(n.privateKey, payload)

	for name, addr := range n.clusterAddr {
		port := n.clusterPort[name]
		target := addr + ":" + strconv.Itoa(port)
		netConn, err := n.trans.GetConn(target)
		if err != nil {
			return err
		}
		if err := conn.SendMsg(netConn, SMVBA_VOTETag, msg, sig); err != nil {
			_ = n.trans.ReturnConn(netConn)
			return err
		}
		_ = n.trans.ReturnConn(netConn)
	}
	return nil
}

// broadcastHaltMsg broadcasts a HALT message to all nodes
func (n *Node) broadcastHaltMsg(msg *HALTMsg) error {
	payload, err := utils.EncodeBytes(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(n.privateKey, payload)

	for name, addr := range n.clusterAddr {
		port := n.clusterPort[name]
		target := addr + ":" + strconv.Itoa(port)
		netConn, err := n.trans.GetConn(target)
		if err != nil {
			return err
		}
		if err := conn.SendMsg(netConn, SMVBA_HALTTag, msg, sig); err != nil {
			_ = n.trans.ReturnConn(netConn)
			return err
		}
		_ = n.trans.ReturnConn(netConn)
	}
	return nil
}

// broadcastCallHelpMsg broadcasts a CALLHELP message to all nodes
func (n *Node) broadcastCallHelpMsg(msg *CALLHELPMsg) error {
	payload, err := utils.EncodeBytes(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(n.privateKey, payload)

	for name, addr := range n.clusterAddr {
		port := n.clusterPort[name]
		target := addr + ":" + strconv.Itoa(port)
		netConn, err := n.trans.GetConn(target)
		if err != nil {
			return err
		}
		if err := conn.SendMsg(netConn, CALLHELPTag, msg, sig); err != nil {
			_ = n.trans.ReturnConn(netConn)
			return err
		}
		_ = n.trans.ReturnConn(netConn)
	}
	return nil
}

// sendHelpMsg sends a HELP message to a specific node
func (n *Node) sendHelpMsg(target string, msg *HELPMsg) error {
	payload, err := utils.EncodeBytes(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(n.privateKey, payload)

	addr := n.clusterAddr[target]
	port := n.clusterPort[target]
	targetAddr := addr + ":" + strconv.Itoa(port)

	netConn, err := n.trans.GetConn(targetAddr)
	if err != nil {
		return err
	}
	if err := conn.SendMsg(netConn, HELPTag, msg, sig); err != nil {
		_ = n.trans.ReturnConn(netConn)
		return err
	}
	_ = n.trans.ReturnConn(netConn)
	return nil
}
