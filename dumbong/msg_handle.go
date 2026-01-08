package dumbong

import (
	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
)

// HandleMsgLoop is the main message handling loop
func (n *Node) HandleMsgLoop() {
	msgCh := n.trans.MsgChan()

	for msgWithSig := range msgCh {
		if n.isFaulty {
			continue
		}

		// Dispatch based on message type
		var signer string
		var handle func()
		var onVerifyFail func()

		switch msgWithSig.RpcType {
		case BroadcastProposalTag:
			if m, ok := msgWithSig.Msg.(BroadcastProposalMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify BroadcastProposal signature", "epoch", m.Epoch, "sender", m.Proposer)
				}
				handle = func() { go n.handleBroadcastProposal(&m) }
			}
		case BroadcastVoteTag:
			if m, ok := msgWithSig.Msg.(BroadcastVoteMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify BroadcastVote signature", "epoch", m.Epoch, "sender", m.Proposer)
				}
				handle = func() { go n.handleBroadcastVote(&m) }
			}
		case SMVBA_PB1_VALTag:
			if m, ok := msgWithSig.Msg.(pb.VALMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify SMVBA PB1 VAL signature", "epoch", m.DataSN, "sender", m.Proposer)
				}
				handle = func() { go n.handleSMVBAPB1Val(&m) }
			}
		case SMVBA_PB1_ECHOTag:
			if m, ok := msgWithSig.Msg.(pb.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify SMVBA PB1 ECHO signature", "epoch", m.DataSN, "sender", m.Sender)
				}
				handle = func() { go n.handleSMVBAPB1Echo(&m) }
			}
		case SMVBA_PB2_VALTag:
			if m, ok := msgWithSig.Msg.(pb.VALMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify SMVBA PB2 VAL signature", "epoch", m.DataSN, "sender", m.Proposer)
				}
				handle = func() { go n.handleSMVBAPB2Val(&m) }
			}
		case SMVBA_PB2_ECHOTag:
			if m, ok := msgWithSig.Msg.(pb.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify SMVBA PB2 ECHO signature", "epoch", m.DataSN, "sender", m.Sender)
				}
				handle = func() { go n.handleSMVBAPB2Echo(&m) }
			}
		case SMVBA_FINISHTag:
			if m, ok := msgWithSig.Msg.(FINISHMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify FINISH signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleFinishMsg(&m) }
			}
		case SMVBA_LE_SHARETag:
			if m, ok := msgWithSig.Msg.(le.SHAREMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify LE SHARE signature", "lename", m.Lename, "sender", m.Sender)
				}
				handle = func() { go n.handleLEShareMsg(&m) }
			}
		case SMVBA_DONETag:
			if m, ok := msgWithSig.Msg.(DONEMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify DONE signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleDoneMsg(&m) }
			}
		case SMVBA_PREVOTETag:
			if m, ok := msgWithSig.Msg.(PREVOTEMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify PREVOTE signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handlePreVoteMsg(&m) }
			}
		case SMVBA_VOTETag:
			if m, ok := msgWithSig.Msg.(VOTEMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify VOTE signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleVoteMsg(&m) }
			}
		case SMVBA_HALTTag:
			if m, ok := msgWithSig.Msg.(HALTMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify HALT signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleHaltMsg(&m) }
			}
		case CALLHELPTag:
			if m, ok := msgWithSig.Msg.(CALLHELPMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify CALLHELP signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleCallHelpMsg(&m) }
			}
		case HELPTag:
			if m, ok := msgWithSig.Msg.(HELPMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify HELP signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleHelpMsg(&m) }
			}
		}

		if handle == nil {
			continue
		}

		// Verify signature
		if !n.verifySigED25519(signer, msgWithSig.Msg, msgWithSig.Sig) {
			if onVerifyFail != nil {
				onVerifyFail()
			}
			continue
		}

		// Execute handler
		handle()
	}
}

// ============================================================================
// Broadcast Process Message Handlers
// ============================================================================

// handleBroadcastProposal handles incoming broadcast proposals
func (n *Node) handleBroadcastProposal(m *BroadcastProposalMsg) {
	n.logger.Debug("received broadcast proposal", "epoch", m.Epoch, "proposer", m.Proposer)

	// Store the block
	n.broadcastLock.Lock()
	if _, exists := n.receivedBlocks[m.Epoch]; !exists {
		n.receivedBlocks[m.Epoch] = make(map[uint64]*Block)
	}
	proposerID := n.clusterIndex[m.Proposer]
	n.receivedBlocks[m.Epoch][proposerID] = m.Block
	n.broadcastLock.Unlock()

	// Store in ledger
	n.receiveBlock(m.Epoch, m.Block)

	// Send vote for this block
	if err := n.broadcastVote(m.Epoch, proposerID); err != nil {
		n.logger.Error("failed to broadcast vote", "epoch", m.Epoch, "error", err)
	}
}

// handleBroadcastVote handles incoming broadcast votes
func (n *Node) handleBroadcastVote(m *BroadcastVoteMsg) {
	n.broadcastLock.Lock()
	defer n.broadcastLock.Unlock()

	if _, exists := n.broadcastVotes[m.Epoch]; !exists {
		n.broadcastVotes[m.Epoch] = make(map[uint64]map[string]bool)
	}
	if _, exists := n.broadcastVotes[m.Epoch][m.BlockID]; !exists {
		n.broadcastVotes[m.Epoch][m.BlockID] = make(map[string]bool)
	}

	n.broadcastVotes[m.Epoch][m.BlockID][m.Proposer] = true

	// Check if we have n-f votes for this block
	voteCount := len(n.broadcastVotes[m.Epoch][m.BlockID])
	if voteCount >= n.quorumNum {
		n.logger.Debug("received n-f votes for block", "epoch", m.Epoch, "blockID", m.BlockID, "votes", voteCount)
	}
}

// ============================================================================
// SMVBA Message Handlers (delegated to smvba.go)
// ============================================================================

// handleSMVBAPB1Val handles SMVBA PB1 VAL messages
func (n *Node) handleSMVBAPB1Val(m *pb.VALMsg) {
	epoch, view, err := extractEpochViewFromPBName(m.Pbname)
	if err != nil {
		n.logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb1Inst := n.getOrCreateSMVBAPB1(epoch, view)
	pb1Inst.HandlePBValMsg(n.privateKey, m)
}

// handleSMVBAPB1Echo handles SMVBA PB1 ECHO messages
func (n *Node) handleSMVBAPB1Echo(m *pb.ECHOMsg) {
	epoch, view, err := extractEpochViewFromPBName(m.Pbname)
	if err != nil {
		n.logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb1Inst := n.getOrCreateSMVBAPB1(epoch, view)
	pb1Inst.HandlePBEchoMsg(m)
}

// handleSMVBAPB2Val handles SMVBA PB2 VAL messages
func (n *Node) handleSMVBAPB2Val(m *pb.VALMsg) {
	epoch, view, err := extractEpochViewFromPBName(m.Pbname)
	if err != nil {
		n.logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb2Inst := n.getOrCreateSMVBAPB2(epoch, view)
	pb2Inst.HandlePBValMsg(n.privateKey, m)
}

// handleSMVBAPB2Echo handles SMVBA PB2 ECHO messages
func (n *Node) handleSMVBAPB2Echo(m *pb.ECHOMsg) {
	epoch, view, err := extractEpochViewFromPBName(m.Pbname)
	if err != nil {
		n.logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb2Inst := n.getOrCreateSMVBAPB2(epoch, view)
	pb2Inst.HandlePBEchoMsg(m)
}

// handleFinishMsg, handleDoneMsg, handlePreVoteMsg, handleVoteMsg, handleHaltMsg
// These are implemented in smvba.go

// handleLEShareMsg handles Leader Election SHARE messages
func (n *Node) handleLEShareMsg(m *le.SHAREMsg) {
	epoch, view, err := extractEpochViewFromLEName(m.Lename)
	if err != nil {
		n.logger.Error("failed to extract epoch and view from LE name", "lename", m.Lename, "error", err)
		return
	}
	leInst := n.getOrCreateSMVBALE(epoch, view)
	leInst.HandleShareMsg(m)
}

// handleCallHelpMsg handles CALLHELP messages
func (n *Node) handleCallHelpMsg(m *CALLHELPMsg) {
	// Recovery mechanism - not implemented in basic version
	n.logger.Debug("received CALLHELP", "epoch", m.ID, "proposer", m.Proposer)
}

// handleHelpMsg handles HELP messages
func (n *Node) handleHelpMsg(m *HELPMsg) {
	// Recovery mechanism - not implemented in basic version
	n.logger.Debug("received HELP", "epoch", m.ID, "proposer", m.Proposer)
}
