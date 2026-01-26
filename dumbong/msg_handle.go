package dumbong

import (
	"fmt"
	"time"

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
				handle = func() { go n.HandleSMVBAPB1Val(&m) }
			}
		case SMVBA_PB1_ECHOTag:
			if m, ok := msgWithSig.Msg.(pb.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify SMVBA PB1 ECHO signature", "epoch", m.DataSN, "sender", m.Sender)
				}
				handle = func() { go n.HandleSMVBAPB1Echo(&m) }
			}
		case SMVBA_PB2_VALTag:
			if m, ok := msgWithSig.Msg.(pb.VALMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify SMVBA PB2 VAL signature", "epoch", m.DataSN, "sender", m.Proposer)
				}
				handle = func() { go n.HandleSMVBAPB2Val(&m) }
			}
		case SMVBA_PB2_ECHOTag:
			if m, ok := msgWithSig.Msg.(pb.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify SMVBA PB2 ECHO signature", "epoch", m.DataSN, "sender", m.Sender)
				}
				handle = func() { go n.HandleSMVBAPB2Echo(&m) }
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
				handle = func() { go n.HandleLEShareMsg(&m) }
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
		case PullRequestTag:
			if m, ok := msgWithSig.Msg.(PullRequestMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify PullRequest signature", "Epoch", m.Epoch, "sender", m.Sender)
				}
				handle = func() { go n.handlePullRequest(&m) }
			}
		case PullResponseTag:
			if m, ok := msgWithSig.Msg.(PullResponseMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify PullResponse signature", "Epoch", m.Epoch, "sender", m.Sender)
				}
				handle = func() { go n.handlePullResponse(&m) }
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
		if !n.VerifySigED25519(signer, msgWithSig.Msg, msgWithSig.Sig) {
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
		n.Logger.Info("received future Epoch proposal, missing slots",
			"Epoch", Epoch, "lastSeen", lastSeenSlot, "proposer", m.Proposer)
	}
	n.lastBroadcastedEpoch[proposerID] = Epoch
	n.broadcastLock.Unlock()

	// Mark TX_{j,s-1} as "fixed" if we have Σ{j,s-1}
	if Epoch > 0 && len(m.PrevThresholdSig) > 0 {
		n.markBlockAsFixed(Epoch-1, proposerID, m.PrevThresholdSig)
	}

	// Record TX_{j,s}
	n.broadcastLock.Lock()
	if _, exists := n.receivedBlocks[Epoch]; !exists {
		n.receivedBlocks[Epoch] = make(map[uint64]*Block)
	}
	n.receivedBlocks[Epoch][proposerID] = m.Block
	n.broadcastLock.Unlock()

	// Record broadcast start time using block's timestamp
	dataSN := Epoch*uint64(n.NodeNum) + proposerID
	n.stats.SetBroadcastStartTime(dataSN, m.Block.Timestamp)

	// Store in ledger as received
	n.receiveBlock(Epoch, m.Block)

	// Update current-cert vector based on received proposal
	// When we receive epoch E proposal from proposer j:
	// - This means proposer j has TX for slot E → current_j = E
	// - If epoch > 0 and has PrevThresholdSig: proves slot E-1 is fixed (used for verification)
	// - Update current_j to the current epoch/slot being proposed
	n.updateCertVectorForProposal(proposerID, Epoch, m.Block, m.PrevThresholdSig)

	// Compute partial signature Σs on received proposal TX_{j,s}
	sigShare := n.computePartialSignature(m.Block)

	// Send VOTE message carrying Σs to proposer (unicast, not broadcast)
	if err := n.sendVoteToProposer(Epoch, proposerID, sigShare); err != nil {
		n.Logger.Error("failed to send vote to proposer", "Epoch", Epoch, "proposerID", proposerID, "error", err)
	}
}

// handleBroadcastVote handles incoming broadcast votes with threshold signature shares
func (n *Node) handleBroadcastVote(m *BroadcastVoteMsg) {
	n.broadcastLock.Lock()

	Epoch := m.Epoch
	proposerID := m.ProposerID

	if proposerID != n.Index {
		n.broadcastLock.Unlock()
		return
	}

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

		// After aggregating threshold signature, check if ready for next MVBA
		// This is important because the threshold signature might enable progress
		n.broadcastLock.Unlock()
		return
	}

	n.broadcastLock.Unlock()
}

// ============================================================================
// SMVBA Message Handlers (delegated to smvba.go)
// ============================================================================

// handleSMVBAPB1Val, handleSMVBAPB1Echo, handleSMVBAPB2Val, handleSMVBAPB2Echo, handleFinishMsg, handleDoneMsg, handlePreVoteMsg, handleVoteMsg, handleHaltMsg, and handleLEShareMsg are implemented in smvba.go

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

// ============================================================================
// Broadcast Process Helper Functions
// ============================================================================

// updateCertVectorForProposal updates the cert vector when receiving a proposal
func (n *Node) updateCertVectorForProposal(proposerID, epoch uint64, block *Block, prevThresholdSig []byte) {
	n.broadcastLock.Lock()
	defer n.broadcastLock.Unlock()

	blockDigest := utils.HashBytes([]byte(fmt.Sprintf("%v", block.Transactions)))

	if epoch > 0 && len(prevThresholdSig) > 0 {
		// For epoch > 0 with threshold sig: update current_j = Epoch (current slot)
		// The PrevThresholdSig proves Epoch-1 is fixed, so we can advance current_j
		n.currentCertVector[proposerID] = &CertEntry{
			Current:      epoch,            // current_j = current slot index
			Digest:       blockDigest,      // digest of TX_{j,Epoch}
			ThresholdSig: prevThresholdSig, // Σ_j from previous slot (proof of progress)
		}
		n.Logger.Debug("updated cert vector", "proposer", proposerID, "current", epoch)
	} else if epoch == 0 && n.currentCertVector[proposerID] == nil {
		// For epoch 0: initialize current_j = 0 (no previous threshold sig)
		n.currentCertVector[proposerID] = &CertEntry{
			Current:      0,
			Digest:       blockDigest,
			ThresholdSig: []byte{},
		}
		n.Logger.Debug("initialized cert vector for epoch 0", "proposer", proposerID)
	}
}

// markBlockAsFixed marks a block as fixed (confirmed by quorum)
func (n *Node) markBlockAsFixed(Epoch uint64, proposerID uint64, thresholdSig []byte) {
	n.Lock.Lock()
	defer n.Lock.Unlock()

	if n.ledger.BlockStatus[Epoch] == nil {
		n.ledger.BlockStatus[Epoch] = make(map[uint64]uint8)
	}
	n.ledger.BlockStatus[Epoch][proposerID] = BlockStatusFixed

	dataSN := Epoch*uint64(n.NodeNum) + proposerID
	n.stats.SetBroadcastEndTime(dataSN, time.Now().UnixNano())

	n.Logger.Debug("marked block as fixed", "Epoch", Epoch, "proposer", proposerID)
}

// computePartialSignature computes a partial threshold signature on a block
func (n *Node) computePartialSignature(block *Block) []byte {
	// Sign with threshold signature private key share or use dummy value
	var sigShare []byte
	if n.useThresholdCrypto {
		// Hash the block data
		blockData := []byte(fmt.Sprintf("%v", block.Transactions))
		blockHash := utils.HashBytes(blockData)
		sigShare = sign.SignTSPartial(n.TsPrivateKey, blockHash)
	} else {
		// Simulation mode: use dummy signature
		sigShare = []byte("dummy_dumbong_vote_sig")
	}

	return sigShare
}

// checkAndSignalMVBAReady checks if ready to start next MVBA
// wait for at least n-f broadcasts deliver new transactions,
// i.e., current_j > ordered_j for at least n-f distinct j
func (n *Node) checkAndSignalMVBAReady() {
	n.broadcastLock.Lock()
	defer n.broadcastLock.Unlock()

	// Check if current MVBA epoch has already been signaled to start by this node
	if n.mvbaEpochStarted[n.currentMVBAEpoch] {
		return
	}

	// Count how many proposers have new transactions (current_j > ordered_j)
	// Special case for MVBA epoch 0: count proposers that have current_j >= 0 (have slot 0)
	// For MVBA epoch > 0: STRICTLY require current_j > ordered_j (have NEW slots)
	readyCount := 0
	currentValues := make([]uint64, n.NodeNum)
	orderedValues := make([]uint64, n.NodeNum)

	for pid := uint64(0); pid < uint64(n.NodeNum); pid++ {
		orderedValues[pid] = n.orderedIndices[pid]
		if certEntry, exists := n.currentCertVector[pid]; exists {
			currentValues[pid] = certEntry.Current
			ordered := n.orderedIndices[pid]
			// For MVBA epoch 0: accept current_j == ordered == 0 (have received slot 0)
			// For MVBA epoch > 0: STRICTLY require current_j > ordered_j (have new slots)
			if n.currentMVBAEpoch == 0 {
				if certEntry.Current >= ordered {
					readyCount++
				}
			} else {
				// Only count nodes with strictly new data
				if certEntry.Current > ordered {
					readyCount++
				}
			}
			if readyCount >= n.QuorumNum {
				break
			}
		}
	}

	// If at least n-f proposers have new transactions, signal MVBA ready
	if readyCount >= n.QuorumNum {
		n.Logger.Debug("MVBA ready condition met", "mvbaEpoch", n.currentMVBAEpoch,
			"readyCount", readyCount, "required", n.QuorumNum,
			"current", fmt.Sprintf("%v", currentValues),
			"ordered", fmt.Sprintf("%v", orderedValues))

		// Send non-blocking signal (don't set mvbaEpochStarted here, let startSMVBA do it)
		select {
		case n.mvbaReady <- struct{}{}:
			// Successfully signaled
		default:
			// Channel full, signal already pending
		}
	}
}

// ============================================================================
// SMVBA Vote Handling Helper Functions
// ============================================================================

// waitForVoteShares waits for 2f+1 VOTE messages using channel notification
func (n *Node) waitForVoteShares(Epoch uint64) {
	// Create channel for this Epoch if needed
	n.broadcastLock.Lock()
	if n.voteReady[Epoch] == nil {
		n.voteReady[Epoch] = make(chan struct{}, 1)
	}
	voteChan := n.voteReady[Epoch]
	n.broadcastLock.Unlock()

	// Wait for notification or timeout
	select {
	case <-voteChan:
		n.Logger.Debug("received vote ready signal", "Epoch", Epoch)
	case <-time.After(5 * time.Second):
		n.Logger.Warn("timeout waiting for vote shares", "Epoch", Epoch)
	}
}

// aggregateThresholdSigLocked aggregates threshold signature shares (caller must hold lock)
func (n *Node) aggregateThresholdSigLocked(Epoch uint64, proposerID uint64) {
	if n.broadcastVoteSigs[Epoch] == nil || n.broadcastVoteSigs[Epoch][proposerID] == nil {
		return
	}

	// Check if we have the block needed to sign
	if n.receivedBlocks[Epoch] == nil || n.receivedBlocks[Epoch][proposerID] == nil {
		// Block not found - check if we already sent a pull request
		if n.pendingPulls[Epoch] == nil {
			n.pendingPulls[Epoch] = make(map[uint64]bool)
		}

		if !n.pendingPulls[Epoch][proposerID] {
			// Mark as pull requested and broadcast pull request
			n.pendingPulls[Epoch][proposerID] = true
			n.Logger.Info("block not found, sending pull request", "Epoch", Epoch, "proposerID", proposerID)

			// Send pull request and wait with timeout
			go func() {
				if err := n.broadcastPullRequest(Epoch, proposerID); err != nil {
					n.Logger.Error("failed to broadcast pull request", "error", err, "Epoch", Epoch, "proposerID", proposerID)
				}
			}()

			// Wait for pull response with timeout
			go func() {
				ticker := time.NewTicker(10 * time.Millisecond)
				defer ticker.Stop()
				timeout := time.After(2 * time.Second)

				for {
					select {
					case <-ticker.C:
						// Check if block has been received
						n.broadcastLock.RLock()
						hasBlock := n.receivedBlocks[Epoch] != nil && n.receivedBlocks[Epoch][proposerID] != nil
						n.broadcastLock.RUnlock()

						if hasBlock {
							// Block received via pull response, retry aggregation
							n.broadcastLock.Lock()
							n.aggregateThresholdSigLocked(Epoch, proposerID)
							n.broadcastLock.Unlock()
							return
						}

					case <-timeout:
						// Timeout - create dummy block to continue
						n.Logger.Error("pull request timeout, creating dummy block", "Epoch", Epoch, "proposerID", proposerID)
						n.broadcastLock.Lock()
						if n.receivedBlocks[Epoch] == nil {
							n.receivedBlocks[Epoch] = make(map[uint64]*Block)
						}
						if n.receivedBlocks[Epoch][proposerID] == nil {
							dummyBlock := n.NewBlockWithSlot(Epoch, []byte(fmt.Sprintf("Auto-generated block for proposer %d slot %d", proposerID, Epoch)))
							n.receivedBlocks[Epoch][proposerID] = dummyBlock
						}
						// Retry aggregation with dummy block
						n.aggregateThresholdSigLocked(Epoch, proposerID)
						n.broadcastLock.Unlock()
						return
					}
				}
			}()
		}
		return
	}

	// Aggregate shares into threshold signature using proper TBLS recovery or use dummy value
	var thresholdSig []byte
	if n.useThresholdCrypto {
		block := n.receivedBlocks[Epoch][proposerID]
		blockData := []byte(fmt.Sprintf("%v", block.Transactions))
		blockHash := utils.HashBytes(blockData)
		sigShares := n.broadcastVoteSigs[Epoch][proposerID]
		shares := make([][]byte, 0, len(sigShares))
		for _, share := range sigShares {
			shares = append(shares, share)
		}
		thresholdSig = sign.AssembleIntactTSPartial(shares, n.TsPublicKey, blockHash, n.QuorumNum, n.NodeNum)
	} else {
		// Simulation mode: use dummy signature
		thresholdSig = []byte("dummy_dumbong_threshold_sig")
	}

	if n.thresholdSigs[Epoch] == nil {
		n.thresholdSigs[Epoch] = make(map[uint64][]byte)
	}
	n.thresholdSigs[Epoch][proposerID] = thresholdSig

	n.Logger.Debug("aggregated threshold signature", "Epoch", Epoch, "proposer", proposerID,
		"sigLen", len(thresholdSig))
}

// ============================================================================
// Pull Request Handling
// ============================================================================

// handlePullRequest handles incoming pull requests
// Responds with the block if available
func (n *Node) handlePullRequest(msg *PullRequestMsg) {
	n.broadcastLock.RLock()
	defer n.broadcastLock.RUnlock()

	Epoch := msg.Epoch
	proposerID := msg.ProposerID

	// Check if we have the block
	if n.receivedBlocks[Epoch] == nil || n.receivedBlocks[Epoch][proposerID] == nil {
		n.Logger.Debug("pull request received but block not available",
			"Epoch", Epoch, "proposerID", proposerID, "requester", msg.Sender)
		return
	}

	block := n.receivedBlocks[Epoch][proposerID]
	response := PullResponseMsg{
		Sender:     n.Name,
		ProposerID: proposerID,
		Epoch:      Epoch,
		Block:      block,
	}

	go n.sendPullResponse(&response, msg.Sender)
	n.Logger.Debug("sent pull response", "Epoch", Epoch, "proposerID", proposerID, "to", msg.Sender)
}

// handlePullResponse handles incoming pull responses
func (n *Node) handlePullResponse(msg *PullResponseMsg) {
	if msg.Block == nil {
		return
	}

	Epoch := msg.Epoch
	proposerID := msg.ProposerID

	n.broadcastLock.Lock()
	defer n.broadcastLock.Unlock()

	// Check if we still need this block
	if n.receivedBlocks[Epoch] != nil && n.receivedBlocks[Epoch][proposerID] != nil {
		n.Logger.Info("received pull response but already have block", "Epoch", Epoch, "proposerID", proposerID, "from", msg.Sender)
		return // Already have it
	}

	// Store the block
	if n.receivedBlocks[Epoch] == nil {
		n.receivedBlocks[Epoch] = make(map[uint64]*Block)
	}
	n.receivedBlocks[Epoch][proposerID] = msg.Block

	n.Logger.Info("received block via pull", "Epoch", Epoch, "proposerID", proposerID, "from", msg.Sender)

	// Try to aggregate threshold signature now that we have the block
	n.aggregateThresholdSigLocked(Epoch, proposerID)
}
