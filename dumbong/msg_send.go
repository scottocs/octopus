package dumbong

import (
	"strconv"

	"github.com/scottocs/octopus/broadcast_primitive/utils"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
)

// ============================================================================
// Broadcast Process Message Sending
// ============================================================================

// broadcastProposal broadcasts a block proposal
func (n *Node) broadcastProposal(block *Block) error {
	msg := &BroadcastProposalMsg{
		Proposer: n.name,
		Epoch:    block.Epoch,
		Block:    block,
	}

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
		if err := conn.SendMsg(netConn, BroadcastProposalTag, msg, sig); err != nil {
			_ = n.trans.ReturnConn(netConn)
			return err
		}
		_ = n.trans.ReturnConn(netConn)
	}
	return nil
}

// broadcastVote broadcasts a vote for a block
func (n *Node) broadcastVote(epoch uint64, blockID uint64) error {
	msg := &BroadcastVoteMsg{
		Proposer: n.name,
		Epoch:    epoch,
		BlockID:  blockID,
	}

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
		if err := conn.SendMsg(netConn, BroadcastVoteTag, msg, sig); err != nil {
			_ = n.trans.ReturnConn(netConn)
			return err
		}
		_ = n.trans.ReturnConn(netConn)
	}
	return nil
}

// ============================================================================
// SMVBA Message Sending
// ============================================================================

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

// broadcastHelpMsg broadcasts a HELP message to all nodes
func (n *Node) broadcastHelpMsg(msg *HELPMsg) error {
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
		if err := conn.SendMsg(netConn, HELPTag, msg, sig); err != nil {
			_ = n.trans.ReturnConn(netConn)
			return err
		}
		_ = n.trans.ReturnConn(netConn)
	}
	return nil
}
