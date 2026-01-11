package dumbong

import (
	"strconv"

	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
)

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
		if err := conn.SendMsg(netConn, BroadcastProposalTag, msg, sig); err != nil {
			_ = n.Trans.ReturnConn(netConn)
			return err
		}
		_ = n.Trans.ReturnConn(netConn)
	}
	return nil
}

// broadcastVote broadcasts a vote with threshold signature share for a block
func (n *Node) broadcastVote(Epoch uint64, proposerID uint64, sigShare []byte) error {
	msg := &BroadcastVoteMsg{
		Proposer:   n.Name,
		Epoch:      Epoch,
		ProposerID: proposerID,
		SigShare:   sigShare,
	}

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
		if err := conn.SendMsg(netConn, BroadcastVoteTag, msg, sig); err != nil {
			_ = n.Trans.ReturnConn(netConn)
			return err
		}
		_ = n.Trans.ReturnConn(netConn)
	}
	return nil
}

// ============================================================================
// SMVBA Message Sending
// ============================================================================

// broadcastFinishMsg broadcasts a FINISH message to all nodes
func (n *Node) broadcastFinishMsg(msg *FINISHMsg) error {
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
		if err := conn.SendMsg(netConn, SMVBA_FINISHTag, msg, sig); err != nil {
			_ = n.Trans.ReturnConn(netConn)
			return err
		}
		_ = n.Trans.ReturnConn(netConn)
	}
	return nil
}

// broadcastDoneMsg broadcasts a DONE message to all nodes
func (n *Node) broadcastDoneMsg(msg *DONEMsg) error {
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
		if err := conn.SendMsg(netConn, SMVBA_DONETag, msg, sig); err != nil {
			_ = n.Trans.ReturnConn(netConn)
			return err
		}
		_ = n.Trans.ReturnConn(netConn)
	}
	return nil
}

// broadcastPreVoteMsg broadcasts a PREVOTE message to all nodes
func (n *Node) broadcastPreVoteMsg(msg *PREVOTEMsg) error {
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
		if err := conn.SendMsg(netConn, SMVBA_PREVOTETag, msg, sig); err != nil {
			_ = n.Trans.ReturnConn(netConn)
			return err
		}
		_ = n.Trans.ReturnConn(netConn)
	}
	return nil
}

// broadcastVoteMsg broadcasts a VOTE message to all nodes
func (n *Node) broadcastVoteMsg(msg *VOTEMsg) error {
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
		if err := conn.SendMsg(netConn, SMVBA_VOTETag, msg, sig); err != nil {
			_ = n.Trans.ReturnConn(netConn)
			return err
		}
		_ = n.Trans.ReturnConn(netConn)
	}
	return nil
}

// broadcastHaltMsg broadcasts a HALT message to all nodes
func (n *Node) broadcastHaltMsg(msg *HALTMsg) error {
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
		if err := conn.SendMsg(netConn, SMVBA_HALTTag, msg, sig); err != nil {
			_ = n.Trans.ReturnConn(netConn)
			return err
		}
		_ = n.Trans.ReturnConn(netConn)
	}
	return nil
}

// broadcastCallHelpMsg broadcasts a CALLHELP message to all nodes
func (n *Node) broadcastCallHelpMsg(msg *CALLHELPMsg) error {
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
		if err := conn.SendMsg(netConn, CALLHELPTag, msg, sig); err != nil {
			_ = n.Trans.ReturnConn(netConn)
			return err
		}
		_ = n.Trans.ReturnConn(netConn)
	}
	return nil
}

// broadcastHelpMsg broadcasts a HELP message to all nodes
func (n *Node) broadcastHelpMsg(msg *HELPMsg) error {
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
		if err := conn.SendMsg(netConn, HELPTag, msg, sig); err != nil {
			_ = n.Trans.ReturnConn(netConn)
			return err
		}
		_ = n.Trans.ReturnConn(netConn)
	}
	return nil
}
