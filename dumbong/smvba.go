package dumbong

import (
	"bytes"
	"fmt"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/common/smvba"
	"github.com/scottocs/octopus/common/utils"
)

// ============================================================================
// SMVBA Protocol-Specific Implementation for Dumbo-NG
// ============================================================================
// TERMINOLOGY CLARIFICATION:
// - In code: "Epoch" field (e.g., Block.Epoch, msg.Epoch) = slot index in PDF
// - In PDF: "epoch" (e.g., MVBA[e]) = agreement epoch, can cover multiple slots
// - Each MVBA epoch processes multiple slots from different proposers
// - Example: MVBA epoch 1 may commit blocks from slots 0,1,2... depending on current-cert'

// PrepareWiData prepares the Wi (working vector) data for SMVBA input
// MVBA[e] takes current-cert as input
func (n *Node) PrepareWiData(epoch uint64) ([]byte, error) {
	n.broadcastLock.RLock()
	defer n.broadcastLock.RUnlock()

	// Build current-cert vector to pass to MVBA
	// current-cert = [(current_1, digest_1, Σ_1), ..., (current_n, digest_n, Σ_n)]
	certVector := make([]*CertEntry, n.NodeNum)
	currentValues := make([]uint64, n.NodeNum)
	orderedValues := make([]uint64, n.NodeNum)

	for i := 0; i < n.NodeNum; i++ {
		ordered := n.orderedIndices[uint64(i)]
		orderedValues[i] = ordered

		if entry, exists := n.currentCertVector[uint64(i)]; exists {
			certVector[i] = entry
			currentValues[i] = entry.Current
		} else {
			// Initialize with zero values if not present
			certVector[i] = &CertEntry{
				Current:      0,
				Digest:       []byte{},
				ThresholdSig: []byte{},
			}
			currentValues[i] = 0
		}
	}

	// Check if we have enough nodes with progress
	// For epoch 0: require at least n-f nodes to have slot 0 (current >= ordered == 0)
	// For epoch > 0: require at least n-f nodes to have NEW data (current > ordered)
	// This prevents starting MVBA with stale data
	progressCount := 0
	for i := 0; i < n.NodeNum; i++ {
		if epoch == 0 {
			// For epoch 0: accept current >= ordered (both should be 0, meaning we have slot 0)
			if currentValues[i] >= orderedValues[i] {
				progressCount++
			}
		} else {
			// For epoch > 0: strictly require new data (current > ordered)
			if currentValues[i] > orderedValues[i] {
				progressCount++
			}
		}
	}

	if progressCount < n.QuorumNum {
		n.Logger.Debug("insufficient progress for MVBA, skipping",
			"epoch", epoch,
			"progressCount", progressCount,
			"required", n.QuorumNum,
			"current", fmt.Sprintf("%v", currentValues),
			"ordered", fmt.Sprintf("%v", orderedValues))
		return nil, fmt.Errorf("insufficient progress: only %d nodes have new data", progressCount)
	}

	// Encode current-cert vector
	data, err := utils.Encode(certVector)
	if err != nil {
		return nil, fmt.Errorf("failed to encode current-cert vector: %w", err)
	}

	// Log progress info
	totalNewSlots := 0
	for i := 0; i < n.NodeNum; i++ {
		if currentValues[i] > orderedValues[i] {
			totalNewSlots += int(currentValues[i] - orderedValues[i])
		}
	}

	n.Logger.Debug("prepared current-cert data for MVBA",
		"epoch", epoch,
		"progressCount", progressCount,
		"totalNewSlots", totalNewSlots,
		"current", fmt.Sprintf("%v", currentValues),
		"ordered", fmt.Sprintf("%v", orderedValues))
	return data, nil
}

// CommitBlocksFromWi decodes MVBA output and commits blocks according to current-cert'
// MVBA outputs current-cert' = [(current'_1, digest'_1, Σ'_1), ..., (current'_n, digest'_n, Σ'_n)]
// NOTE: 'epoch' parameter here is the MVBA epoch (e), NOT the slot index
//
//	Each block has its own slot index (Block.Epoch), which may differ from MVBA epoch
func (n *Node) CommitBlocksFromWi(epoch uint64, wiData []byte) {
	defer func() {
		n.broadcastLock.Lock()
		if epoch >= n.currentMVBAEpoch {
			n.currentMVBAEpoch = epoch + 1
		}
		n.broadcastLock.Unlock()
	}()

	if len(wiData) == 0 {
		n.Logger.Debug("no Wi data available, skipping block commit (consensus reached via HALT)", "epoch", epoch)
		return
	}

	// Get the agreement start time that was recorded when SMVBA started
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	// Check if this MVBA epoch has already been processed (prevent duplicate processing)
	n.mvbaLock.RLock()
	alreadyCommitted := mvbaInst.CommittedToLedger
	n.mvbaLock.RUnlock()

	if alreadyCommitted {
		n.Logger.Debug("MVBA epoch already processed, skipping duplicate commit", "epoch", epoch)
		return
	}

	// Mark as committed before processing to prevent concurrent duplicate processing
	n.mvbaLock.Lock()
	if mvbaInst.CommittedToLedger {
		n.mvbaLock.Unlock()
		n.Logger.Debug("MVBA epoch already processed (double-check), skipping", "epoch", epoch)
		return
	}
	mvbaInst.CommittedToLedger = true
	n.mvbaLock.Unlock()

	agreementStartTime := mvbaInst.AgreementStartTime

	// Decode current-cert' (the output vector from MVBA)
	var currentCertPrime []*CertEntry
	if err := utils.Decode(wiData, &currentCertPrime); err != nil {
		n.Logger.Error("failed to decode current-cert' data", "epoch", epoch, "error", err)
		return
	}

	n.Logger.Debug("processing MVBA output current-cert'", "epoch", epoch, "entries", len(currentCertPrime))

	n.broadcastLock.Lock()
	defer n.broadcastLock.Unlock()

	// Statistics
	lastFinalSlots := make([]uint64, n.NodeNum)
	for i := 0; i < n.NodeNum; i++ {
		lastFinalSlots[i] = n.orderedIndices[uint64(i)]
	}
	committedCount := 0

	// Process each proposer's certificate
	for j := uint64(0); j < uint64(len(currentCertPrime)); j++ {
		if currentCertPrime[j] == nil || currentCertPrime[j].Current == 0 {
			n.Logger.Debug("skipping nil cert entry", "epoch", epoch, "proposer", j)
			continue
		}

		certEntry := currentCertPrime[j]
		currentPrime := certEntry.Current
		digestPrime := certEntry.Digest
		ordered := n.orderedIndices[j]

		n.Logger.Debug("processing cert entry", "epoch", epoch, "proposer", j,
			"range", fmt.Sprintf("[ordered: %d, current': %d]", ordered, currentPrime))

		// Skip if current' < ordered (no new batches to commit)
		// Note: current' == ordered means we have the block at slot current' but haven't committed it yet
		if currentPrime < ordered {
			n.Logger.Debug("already ordered", "epoch", epoch, "proposer", j,
				"range", fmt.Sprintf("[ordered: %d, current': %d]", ordered, currentPrime))
			continue // Skip this proposer, but continue processing others
		}

		startSlot := ordered + 1

		// Check if TX_{j,current'_j} was received
		if n.receivedBlocks[currentPrime] == nil || n.receivedBlocks[currentPrime][j] == nil {
			n.Logger.Info("sending pull request", "epoch", epoch, "proposer", j, "slot", currentPrime)
			// Send pull request to retrieve the missing block
			go func(slot, proposerID uint64) {
				if err := n.broadcastPullRequest(slot, proposerID); err != nil {
					n.Logger.Error("failed to send pull request", "slot", slot, "proposer", proposerID, "error", err)
				}
			}(currentPrime, j)
			continue // Skip this proposer for now, will process when block arrives
		}

		block := n.receivedBlocks[currentPrime][j]

		// Verify digest: digest'_j = H(TX_{j,current'_j})
		var blockData []byte
		for _, tx := range block.Transactions {
			blockData = append(blockData, tx...)
		}
		blockDigest := utils.GenMsgHashSum(blockData)
		if len(digestPrime) > 0 && !bytes.Equal(digestPrime, blockDigest) {
			n.Logger.Info("digest mismatch, sending pull request", "epoch", epoch, "proposer", j, "slot", currentPrime)
			// Send pull request to retrieve the correct block
			go func(slot, proposerID uint64) {
				if err := n.broadcastPullRequest(slot, proposerID); err != nil {
					n.Logger.Error("failed to send pull request", "slot", slot, "proposer", proposerID, "error", err)
				}
			}(currentPrime, j)
			continue // Skip this proposer for now, will process when correct block arrives
		}

		// Mark TX_{j,current'_j} as fixed if not already recorded
		if _, exists := n.fixedTX[j][currentPrime]; !exists {
			n.fixedTX[j][currentPrime] = block
			n.Logger.Debug("marked TX as fixed", "epoch", epoch, "proposer", j, "slot", currentPrime)
		}

		// Pack the output: commit batches in range [startSlot, current'_j]
		// For first epoch: startSlot = 0, current' = 0, so we commit slot 0
		// For later epochs: startSlot = ordered + 1, we commit new slots
		allTXPresent := true
		for slot := startSlot; slot <= currentPrime; slot++ {
			if blockToCommit := n.getBlockToCommit(j, slot); blockToCommit != nil {
				// Record agreement start time for this block before committing
				dataSN := slot*uint64(n.NodeNum) + j
				// SetAgreementStartTime only sets if not already exists
				n.stats.SetAgreementStartTime(dataSN, agreementStartTime)

				n.commitBlock(slot, blockToCommit)
				committedCount++
				n.Logger.Debug("committed fixed TX", "mvbaEpoch", epoch, "proposer", j, "slot", slot)
			} else {
				n.Logger.Info("missing TX in range, sending pull request", "mvbaEpoch", epoch, "proposer", j, "slot", slot,
					"range", fmt.Sprintf("[%d, %d]", startSlot, currentPrime))
				// Send pull request to retrieve the missing block
				go func(missingSlot, proposerID uint64) {
					if err := n.broadcastPullRequest(missingSlot, proposerID); err != nil {
						n.Logger.Error("failed to send pull request", "slot", missingSlot, "proposer", proposerID, "error", err)
					}
				}(slot, j)
				allTXPresent = false
				// Don't commit anything in this range until we have all blocks
			}
		}

		// Update ordered_j to current'_j only if all TX in range were present
		// This ensures we don't skip over missing transactions
		if allTXPresent {
			n.orderedIndices[j] = currentPrime
			n.Logger.Debug("updated ordered index", "epoch", epoch, "proposer", j, "ordered", currentPrime)
		} else {
			n.Logger.Warn("not updating ordered index due to missing TX", "epoch", epoch, "proposer", j,
				"current'", currentPrime, "ordered", ordered)
		}
	}

	// Statistics
	currentFinalSlots := make([]uint64, n.NodeNum)
	for i := 0; i < n.NodeNum; i++ {
		currentFinalSlots[i] = n.orderedIndices[uint64(i)]
	}
	committedRange := fmt.Sprintf("%v->%v", lastFinalSlots, currentFinalSlots)

	if n.Index == 0 {
		n.Logger.Info("completed MVBA output processing", "committedBlocks", committedRange)
	}
}

// getBlockToCommit retrieves a block for commitment, preferring fixedTX over receivedBlocks
func (n *Node) getBlockToCommit(proposerID, slot uint64) *Block {
	// Try to get the block from fixedTX first
	if fixedBlock, exists := n.fixedTX[proposerID][slot]; exists {
		return fixedBlock
	}

	// Otherwise try receivedBlocks
	if n.receivedBlocks[slot] != nil && n.receivedBlocks[slot][proposerID] != nil {
		block := n.receivedBlocks[slot][proposerID]
		// Mark it as fixed
		n.fixedTX[proposerID][slot] = block
		return block
	}

	return nil
}

// HandleSMVBAPB1Val handles SMVBA PB1 VAL messages (called from msg_handle.go)
func (n *Node) HandleSMVBAPB1Val(m *pb.VALMsg) {
	// Extract epoch and view from pbname
	epoch, view, err := smvba.ExtractEpochViewFromPBName(m.Pbname, "DumboNG-r")
	if err != nil {
		n.Logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}

	n.smvbaLock.Lock()
	defer n.smvbaLock.Unlock()

	n.broadcastLock.Lock()
	if epoch > n.currentMVBAEpoch {
		n.currentMVBAEpoch = epoch
		mvbaInst := n.getOrCreateMVBAInstance(epoch)
		mvbaInst.AgreementStartTime = time.Now().UnixNano()
		n.broadcastLock.Unlock()
	} else {
		if epoch < n.currentMVBAEpoch {
			n.broadcastLock.Unlock()
			return
		}
		n.broadcastLock.Unlock()
	}

	pb1Inst := n.getOrCreateSMVBAPB1(epoch, view)
	pb1Inst.HandlePBValMsg(n.PrivateKey, m)
}

// HandleSMVBAPB1Echo handles SMVBA PB1 ECHO messages (called from msg_handle.go)
func (n *Node) HandleSMVBAPB1Echo(m *pb.ECHOMsg) {
	// Extract epoch and view from pbname
	epoch, view, err := smvba.ExtractEpochViewFromPBName(m.Pbname, "DumboNG-r")
	if err != nil {
		n.Logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb1Inst := n.getOrCreateSMVBAPB1(epoch, view)
	pb1Inst.HandlePBEchoMsg(m)
}

// HandleSMVBAPB2Val handles SMVBA PB2 VAL messages (called from msg_handle.go)
func (n *Node) HandleSMVBAPB2Val(m *pb.VALMsg) {
	// Extract epoch and view from pbname
	epoch, view, err := smvba.ExtractEpochViewFromPBName(m.Pbname, "DumboNG-r")
	if err != nil {
		n.Logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb2Inst := n.getOrCreateSMVBAPB2(epoch, view)
	pb2Inst.HandlePBValMsg(n.PrivateKey, m)
}

// HandleSMVBAPB2Echo handles SMVBA PB2 ECHO messages (called from msg_handle.go)
func (n *Node) HandleSMVBAPB2Echo(m *pb.ECHOMsg) {
	// Extract epoch and view from pbname
	epoch, view, err := smvba.ExtractEpochViewFromPBName(m.Pbname, "DumboNG-r")
	if err != nil {
		n.Logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb2Inst := n.getOrCreateSMVBAPB2(epoch, view)
	pb2Inst.HandlePBEchoMsg(m)
}

// HandleLEShareMsg handles leader election SHARE messages (called from msg_handle.go)
func (n *Node) HandleLEShareMsg(m *le.SHAREMsg) {
	// Extract epoch and view from LE name
	epoch, view, err := smvba.ExtractEpochViewFromLEName(m.Lename, "DumboNG-r")
	if err != nil {
		n.Logger.Error("failed to extract epoch and view from LE name", "lename", m.Lename, "error", err)
		return
	}

	leInst := n.getOrCreateSMVBALE(epoch, view)
	if err := leInst.HandleShareMsg(m); err != nil {
		n.Logger.Error("failed to handle LE SHARE", "epoch", epoch, "view", view, "sender", m.Sender, "error", err)
	}
}

// ============================================================================
// SMVBA Initialization and Common Logic Delegation
// ============================================================================

// startSMVBA initiates the SMVBA protocol for an epoch
// This delegates to the common SMVBA manager
func (n *Node) startSMVBA(epoch uint64) {
	// First check: avoid lock contention for already started epochs
	n.broadcastLock.RLock()
	alreadyStarted := n.mvbaEpochStarted[epoch]
	n.broadcastLock.RUnlock()

	if alreadyStarted {
		n.Logger.Debug("SMVBA already marked as started for epoch, skipping", "epoch", epoch)
		return
	}

	// Get MVBA instance and check if already started
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.RLock()
	currentStatus := mvbaInst.GetStatus()
	n.mvbaLock.RUnlock()

	// If SMVBA already started for this epoch, skip
	if currentStatus != MVBAStatusInit {
		n.Logger.Debug("SMVBA already started for epoch, skipping",
			"epoch", epoch,
			"currentStatus", currentStatus)
		return
	}

	// Double-check with write lock to prevent race condition
	n.broadcastLock.Lock()
	if n.mvbaEpochStarted[epoch] {
		n.broadcastLock.Unlock()
		n.Logger.Debug("SMVBA already started (double-check), skipping", "epoch", epoch)
		return
	}
	// Mark as started before actually starting to prevent concurrent starts
	n.mvbaEpochStarted[epoch] = true
	n.broadcastLock.Unlock()

	// Record agreement start time when SMVBA begins
	mvbaInst.AgreementStartTime = time.Now().UnixNano()

	n.Logger.Debug("initiating SMVBA for epoch", "epoch", epoch)

	manager := n.getSMVBAManager()
	manager.StartSMVBA(epoch)
}

// getSMVBAManager returns the SMVBA manager with proper context
func (n *Node) getSMVBAManager() *smvba.SMVBAManager {
	ctx := &smvba.SMVBAContext{
		NodeName:           n.Name,
		NodeIndex:          n.Index,
		NodeNum:            n.NodeNum,
		QuorumNum:          n.QuorumNum,
		ClusterName:        n.ClusterName,
		ClusterIndex:       n.ClusterIndex,
		PrivateKey:         n.PrivateKey,
		TsPrivateKey:       n.TsPrivateKey,
		TsPublicKey:        n.TsPublicKey,
		UseThresholdCrypto: n.useThresholdCrypto,
		GetOrCreateMVBAInstance: func(epoch uint64) interface{} {
			return n.getOrCreateMVBAInstance(epoch)
		},
		GetOrCreateSMVBAPB1: n.getOrCreateSMVBAPB1,
		GetOrCreateSMVBAPB2: n.getOrCreateSMVBAPB2,
		GetOrCreateSMVBALE:  n.getOrCreateSMVBALE,
		BroadcastFinishMsg: func(msg interface{}) error {
			return n.broadcastFinishMsg(msg.(*smvba.FINISHMsg))
		},
		BroadcastDoneMsg: func(msg interface{}) error {
			return n.broadcastDoneMsg(msg.(*smvba.DONEMsg))
		},
		BroadcastPreVoteMsg: func(msg interface{}) error {
			return n.broadcastPreVoteMsg(msg.(*smvba.PREVOTEMsg))
		},
		BroadcastVoteMsg: func(msg interface{}) error {
			return n.broadcastVoteMsg(msg.(*smvba.VOTEMsg))
		},
		BroadcastHaltMsg: func(msg interface{}) error {
			return n.broadcastHaltMsg(msg.(*smvba.HALTMsg))
		},
		CommitBlock: func(epoch uint64, block interface{}) {
			n.commitBlock(epoch, block.(*Block))
		},
		Logger:   n.Logger,
		MVBALock: &n.mvbaLock,
	}
	return smvba.NewSMVBAManager(n, ctx)
}

// ============================================================================
// Message Handlers - Delegate to Common SMVBA Manager
// ============================================================================

// handleFinishMsg handles incoming FINISH messages
func (n *Node) handleFinishMsg(m *FINISHMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandleFinishMsg(m, mvbaInst)
}

// handleDoneMsg handles incoming DONE messages
func (n *Node) handleDoneMsg(m *DONEMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandleDoneMsg(m, mvbaInst)
}

// handlePreVoteMsg handles PREVOTE messages
func (n *Node) handlePreVoteMsg(m *PREVOTEMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandlePreVoteMsg(m, mvbaInst)
}

// handleVoteMsg handles VOTE messages
func (n *Node) handleVoteMsg(m *VOTEMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandleVoteMsg(m, mvbaInst)
}

// handleHaltMsg handles HALT messages
func (n *Node) handleHaltMsg(m *HALTMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandleHaltMsg(m, mvbaInst)
}
