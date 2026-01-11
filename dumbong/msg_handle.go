package dumbong

import (
	"fmt"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/sign"
)

// HandleMsgLoop is the main message handling loop
func (n *Node) HandleMsgLoop() {
	msgCh := n.Trans.MsgChan()

	for msgWithSig := range msgCh {
		if n.IsFaulty {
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
					n.Logger.Error("fail to verify BroadcastProposal signature", "Epoch", m.Epoch, "sender", m.Proposer)
				}
				handle = func() { go n.handleBroadcastProposal(&m) }
			}
		case BroadcastVoteTag:
			if m, ok := msgWithSig.Msg.(BroadcastVoteMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify BroadcastVote signature", "Epoch", m.Epoch, "sender", m.Proposer)
				}
				handle = func() { go n.handleBroadcastVote(&m) }
			}
		case SMVBA_PB1_VALTag:
			if m, ok := msgWithSig.Msg.(pb.VALMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify SMVBA PB1 VAL signature", "epoch", m.DataSN, "sender", m.Proposer)
				}
				handle = func() { go n.handleSMVBAPB1Val(&m) }
			}
		case SMVBA_PB1_ECHOTag:
			if m, ok := msgWithSig.Msg.(pb.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify SMVBA PB1 ECHO signature", "epoch", m.DataSN, "sender", m.Sender)
				}
				handle = func() { go n.handleSMVBAPB1Echo(&m) }
			}
		case SMVBA_PB2_VALTag:
			if m, ok := msgWithSig.Msg.(pb.VALMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify SMVBA PB2 VAL signature", "epoch", m.DataSN, "sender", m.Proposer)
				}
				handle = func() { go n.handleSMVBAPB2Val(&m) }
			}
		case SMVBA_PB2_ECHOTag:
			if m, ok := msgWithSig.Msg.(pb.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify SMVBA PB2 ECHO signature", "epoch", m.DataSN, "sender", m.Sender)
				}
				handle = func() { go n.handleSMVBAPB2Echo(&m) }
			}
		case SMVBA_FINISHTag:
			if m, ok := msgWithSig.Msg.(FINISHMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify FINISH signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleFinishMsg(&m) }
			}
		case SMVBA_LE_SHARETag:
			if m, ok := msgWithSig.Msg.(le.SHAREMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify LE SHARE signature", "lename", m.Lename, "sender", m.Sender)
				}
				handle = func() { go n.handleLEShareMsg(&m) }
			}
		case SMVBA_DONETag:
			if m, ok := msgWithSig.Msg.(DONEMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify DONE signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleDoneMsg(&m) }
			}
		case SMVBA_PREVOTETag:
			if m, ok := msgWithSig.Msg.(PREVOTEMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify PREVOTE signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handlePreVoteMsg(&m) }
			}
		case SMVBA_VOTETag:
			if m, ok := msgWithSig.Msg.(VOTEMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify VOTE signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleVoteMsg(&m) }
			}
		case SMVBA_HALTTag:
			if m, ok := msgWithSig.Msg.(HALTMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify HALT signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleHaltMsg(&m) }
			}
		case CALLHELPTag:
			if m, ok := msgWithSig.Msg.(CALLHELPMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify CALLHELP signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleCallHelpMsg(&m) }
			}
		case HELPTag:
			if m, ok := msgWithSig.Msg.(HELPMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify HELP signature", "epoch", m.ID, "sender", m.Proposer)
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
	Epoch := m.Epoch
	proposerID := n.ClusterIndex[m.Proposer]

	n.Logger.Debug("received broadcast proposal", "Epoch", Epoch, "proposer", m.Proposer,
		"hasPrevSig", len(m.PrevThresholdSig) > 0)

	// Check if this is a future Epoch - need to retrieve missing slots first
	n.broadcastLock.Lock()
	lastSeenSlot, exists := n.lastBroadcastedEpoch[proposerID]
	if exists && Epoch > lastSeenSlot+1 {
		n.Logger.Warn("received future Epoch proposal, missing slots",
			"Epoch", Epoch, "lastSeen", lastSeenSlot, "proposer", m.Proposer)
		// TODO: Implement missing Epoch retrieval
		// For now, we'll proceed but note the gap
	}
	n.lastBroadcastedEpoch[proposerID] = Epoch
	n.broadcastLock.Unlock()

	// Mark TX_{j,s-1} as "fixed" if we have 危_{j,s-1}
	if Epoch > 0 && len(m.PrevThresholdSig) > 0 {
		n.markBlockAsFixed(Epoch-1, proposerID, m.PrevThresholdSig)
	}

	// Record TX_{j,s}
	n.broadcastLock.Lock()
	if _, exists := n.receivedBlocks[Epoch]; !exists {
		n.receivedBlocks[Epoch] = make(map[uint64]*Block)
	}
	n.receivedBlocks[Epoch][proposerID] = m.Block

	// Check if this epoch now has enough blocks for agreement
	blockCount := len(n.receivedBlocks[Epoch])
	n.broadcastLock.Unlock()

	// Store in ledger as received
	n.receiveBlock(Epoch, m.Block)

	// Update current-cert vector: (s-1, digest_{j,s-1}, 危_{j,s-1})
	if Epoch > 0 && len(m.PrevThresholdSig) > 0 {
		n.updateCertVector(proposerID, Epoch-1, m.PrevThresholdSig)
	}

	// Compute partial signature 蟽_s on received proposal TX_{j,s}
	sigShare := n.computePartialSignature(m.Block)

	// Send VOTE message carrying 蟽_s to proposer
	if err := n.broadcastVote(Epoch, proposerID, sigShare); err != nil {
		n.Logger.Error("failed to broadcast vote", "Epoch", Epoch, "error", err)
	}

	// If we now have enough blocks, signal epoch ready (non-blocking)
	if blockCount >= n.QuorumNum {
		n.broadcastLock.Lock()
		if !n.epochReadySignaled[Epoch] {
			n.epochReadySignaled[Epoch] = true
			n.broadcastLock.Unlock()
			select {
			case n.epochReady <- Epoch:
				n.Logger.Debug("signaled epoch ready", "epoch", Epoch)
			default:
			}
		} else {
			n.broadcastLock.Unlock()
		}
	}
}

// markBlockAsFixed marks a block as fixed (confirmed by quorum)
func (n *Node) markBlockAsFixed(Epoch uint64, proposerID uint64, thresholdSig []byte) {
	n.Lock.Lock()
	defer n.Lock.Unlock()

	if n.ledger.blockStatus[Epoch] == nil {
		n.ledger.blockStatus[Epoch] = make(map[uint64]uint8)
	}
	n.ledger.blockStatus[Epoch][proposerID] = BlockStatusFixed

	n.Logger.Debug("marked block as fixed", "Epoch", Epoch, "proposer", proposerID)
}

// updateCertVector updates the current-cert vector entry for a proposer
func (n *Node) updateCertVector(proposerID uint64, Epoch uint64, thresholdSig []byte) {
	n.broadcastLock.Lock()
	defer n.broadcastLock.Unlock()

	// Compute digest of the block
	var digest []byte
	if n.receivedBlocks[Epoch] != nil && n.receivedBlocks[Epoch][proposerID] != nil {
		block := n.receivedBlocks[Epoch][proposerID]
		digest = utils.HashBytes([]byte(fmt.Sprintf("%v", block.Transactions)))
	}

	n.currentCertVector[proposerID] = &CertEntry{
		Epoch:        Epoch,
		Digest:       digest,
		ThresholdSig: thresholdSig,
	}

	n.Logger.Debug("updated cert vector", "proposer", proposerID, "Epoch", Epoch)
}

// computePartialSignature computes a partial threshold signature on a block
func (n *Node) computePartialSignature(block *Block) []byte {
	// Hash the block data
	blockData := []byte(fmt.Sprintf("%v", block.Transactions))
	blockHash := utils.HashBytes(blockData)

	// Sign with threshold signature private key share
	sigShare := sign.SignTSPartial(n.TsPrivateKey, blockHash)

	return sigShare
}

// handleBroadcastVote handles incoming broadcast votes with threshold signature shares
func (n *Node) handleBroadcastVote(m *BroadcastVoteMsg) {
	n.broadcastLock.Lock()

	Epoch := m.Epoch
	proposerID := m.ProposerID

	// Initialize vote tracking structures
	if _, exists := n.broadcastVotes[Epoch]; !exists {
		n.broadcastVotes[Epoch] = make(map[uint64]map[string]bool)
	}
	if _, exists := n.broadcastVotes[Epoch][proposerID]; !exists {
		n.broadcastVotes[Epoch][proposerID] = make(map[string]bool)
	}
	if _, exists := n.broadcastVoteSigs[Epoch]; !exists {
		n.broadcastVoteSigs[Epoch] = make(map[uint64]map[string][]byte)
	}
	if _, exists := n.broadcastVoteSigs[Epoch][proposerID]; !exists {
		n.broadcastVoteSigs[Epoch][proposerID] = make(map[string][]byte)
	}

	// Record vote and signature share
	n.broadcastVotes[Epoch][proposerID][m.Proposer] = true
	n.broadcastVoteSigs[Epoch][proposerID][m.Proposer] = m.SigShare

	// Check if we have 2f+1 (quorum) votes for this block
	voteCount := len(n.broadcastVotes[Epoch][proposerID])

	if voteCount >= n.QuorumNum {
		n.Logger.Debug("received 2f+1 votes for block", "Epoch", Epoch, "proposerID", proposerID, "votes", voteCount)

		// Aggregate threshold signature shares
		n.aggregateThresholdSigLocked(Epoch, proposerID)

		// Signal vote ready channel if this is our own proposal
		if proposerID == n.Index {
			if n.voteReady[Epoch] == nil {
				n.voteReady[Epoch] = make(chan struct{}, 1)
			}
			select {
			case n.voteReady[Epoch] <- struct{}{}:
			default:
			}
		}
	}

	n.broadcastLock.Unlock()
}

// ============================================================================
// SMVBA Message Handlers (delegated to smvba.go)
// ============================================================================

// handleSMVBAPB1Val handles SMVBA PB1 VAL messages
func (n *Node) handleSMVBAPB1Val(m *pb.VALMsg) {
	epoch, view, err := extractEpochViewFromPBName(m.Pbname)
	if err != nil {
		n.Logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb1Inst := n.getOrCreateSMVBAPB1(epoch, view)
	pb1Inst.HandlePBValMsg(n.PrivateKey, m)
}

// handleSMVBAPB1Echo handles SMVBA PB1 ECHO messages
func (n *Node) handleSMVBAPB1Echo(m *pb.ECHOMsg) {
	epoch, view, err := extractEpochViewFromPBName(m.Pbname)
	if err != nil {
		n.Logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb1Inst := n.getOrCreateSMVBAPB1(epoch, view)
	pb1Inst.HandlePBEchoMsg(m)
}

// handleSMVBAPB2Val handles SMVBA PB2 VAL messages
func (n *Node) handleSMVBAPB2Val(m *pb.VALMsg) {
	epoch, view, err := extractEpochViewFromPBName(m.Pbname)
	if err != nil {
		n.Logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb2Inst := n.getOrCreateSMVBAPB2(epoch, view)
	pb2Inst.HandlePBValMsg(n.PrivateKey, m)
}

// handleSMVBAPB2Echo handles SMVBA PB2 ECHO messages
func (n *Node) handleSMVBAPB2Echo(m *pb.ECHOMsg) {
	epoch, view, err := extractEpochViewFromPBName(m.Pbname)
	if err != nil {
		n.Logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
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
		n.Logger.Error("failed to extract epoch and view from LE name", "lename", m.Lename, "error", err)
		return
	}
	leInst := n.getOrCreateSMVBALE(epoch, view)
	leInst.HandleShareMsg(m)
}

// handleCallHelpMsg handles CALLHELP messages
func (n *Node) handleCallHelpMsg(m *CALLHELPMsg) {
	// Recovery mechanism - not implemented in basic version
	n.Logger.Debug("received CALLHELP", "epoch", m.ID, "proposer", m.Proposer)
}

// handleHelpMsg handles HELP messages
func (n *Node) handleHelpMsg(m *HELPMsg) {
	// Recovery mechanism - not implemented in basic version
	n.Logger.Debug("received HELP", "epoch", m.ID, "proposer", m.Proposer)
}
