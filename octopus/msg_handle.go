package octopus

import (
	"fmt"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
	"github.com/scottocs/octopus/common/utils"
)

type abaStartRequest struct {
	instanceHeight uint64
	start          uint64
	end            uint64
	value          bool
}

func (n *Node) HandleMsgLoop() {
	msgCh := n.Trans.MsgChan()

	for msgWithSig := range msgCh {
		if n.IsFaulty {
			continue
		}
		// ED25519 verification and RpcType-based dispatch
		var signer string
		var preprocess func() bool
		var handle func()
		var onVerifyFail func()

		switch msgWithSig.RpcType {
		case CBCValTag:
			if m, ok := msgWithSig.Msg.(cbc.VALMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the VALMsg's signature", "instanceID", m.Cbcname,
						"sender", m.Proposer)
				}
				preprocess = func() bool {
					block := &Block{}
					if err := utils.Decode(m.Data, block); err != nil {
						n.Logger.Error("failed to decode block from VALMsg data", "error", err)
						return false
					}
					// Must acquire lock when modifying pendingBlocks to prevent data race
					n.Lock.Lock()
					if _, ok := n.pendingBlocks[block.Epoch]; !ok {
						n.pendingBlocks[block.Epoch] = make(map[uint64]*Block)
					}
					n.pendingBlocks[block.Epoch][block.ProposerID] = block
					n.Lock.Unlock()
					return true
				}
				// Calculate block height from DataSN
				height := m.DataSN / uint64(n.NodeNum)
				cbcInst := n.getOrCreateCBCInstance(height)
				handle = func() { go cbcInst.HandleCBCValMsg(n.PrivateKey, &m) }
			}
		case CBCEchoTag:
			if m, ok := msgWithSig.Msg.(cbc.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the ECHOmsg's signature", "instanceID", m.Cbcname,
						"sender", m.Sender)
				}
				// Calculate block height from DataSN
				height := m.DataSN / uint64(n.NodeNum)
				cbcInst := n.getOrCreateCBCInstance(height)
				handle = func() { go cbcInst.HandleCBCEchoMsg(n.PrivateKey, &m) }
			}
		case CBCFinalTag:
			if m, ok := msgWithSig.Msg.(cbc.FINALMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the READYmsg's signature", "instanceID", m.Cbcname,
						"sender", m.Sender)
				}
				// Calculate block height from DataSN
				height := m.DataSN / uint64(n.NodeNum)
				cbcInst := n.getOrCreateCBCInstance(height)
				handle = func() { go cbcInst.HandleCBCFinalMsg(&m) }
			}
		case ABA_BVALTag:
			if m, ok := msgWithSig.Msg.(aba.BVALMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the BVALMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				// Calculate block height from Start
				height := m.Start / uint64(n.NodeNum)
				abaInst := n.getOrCreateABAInstance(height)
				handle = func() { go abaInst.HandleBVALMsg(&m) }
			}
		case ABA_AUXTag:
			if m, ok := msgWithSig.Msg.(aba.AUXMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the AUXMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				// Calculate block height from Start
				height := m.Start / uint64(n.NodeNum)
				abaInst := n.getOrCreateABAInstance(height)
				handle = func() { go abaInst.HandleAUXMsg(&m) }
			}
		case ABA_CONFTag:
			if m, ok := msgWithSig.Msg.(aba.CONFMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the CONFMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				// Calculate block height from Start
				height := m.Start / uint64(n.NodeNum)
				abaInst := n.getOrCreateABAInstance(height)
				handle = func() { go abaInst.HandleCONFMsg(&m) }
			}
		case ABA_COINSHARETag:
			if m, ok := msgWithSig.Msg.(aba.COINSHAREMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the COINSHAREMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				// Calculate block height from Start
				height := m.Start / uint64(n.NodeNum)
				abaInst := n.getOrCreateABAInstance(height)
				handle = func() { go abaInst.HandleCOINShare(&m) }
			}
		case ABA_DECIDETag:
			if m, ok := msgWithSig.Msg.(aba.DECIDEMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the DECIDEMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				// Calculate block height from Start
				height := m.Start / uint64(n.NodeNum)
				abaInst := n.getOrCreateABAInstance(height)
				handle = func() { go abaInst.HandleDECIDE(&m) }
			}
		case ABA_INITTag:
			if m, ok := msgWithSig.Msg.(aba.INITMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the INITMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				// Calculate block height from Start
				height := m.Start / uint64(n.NodeNum)
				abaInst := n.getOrCreateABAInstance(height)
				handle = func() { go abaInst.HandleINITMsg(&m) }
			}
		case ABA_FINISHTag:
			if m, ok := msgWithSig.Msg.(aba.FINISHMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the FINISHMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				// Calculate block height from Start
				height := m.Start / uint64(n.NodeNum)
				abaInst := n.getOrCreateABAInstance(height)
				handle = func() { go abaInst.HandleFINISHMsg(&m) }
			}
		case PullRequestTag:
			if m, ok := msgWithSig.Msg.(PullRequestMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the PullRequestMsg's signature",
						"sender", m.Sender, "height_k", m.Epoch, "height_i", m.ProposerID)
				}
				handle = func() { go n.handlePullRequest(&m) }
			}
		case PullResponseTag:
			if m, ok := msgWithSig.Msg.(PullResponseMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the PullResponseMsg's signature",
						"sender", m.Sender, "height_k", m.Epoch, "height_i", m.ProposerID)
				}
				handle = func() { go n.handlePullResponse(&m) }
			}
		}

		// If we didn't build a handler, skip this message
		if handle == nil {
			continue
		}

		// Centralized signature verification
		if !n.VerifySigED25519(signer, msgWithSig.Msg, msgWithSig.Sig) {
			if onVerifyFail != nil {
				onVerifyFail()
			}
			continue
		}

		// Optional preprocessing (e.g., decode VAL block and cache)
		if preprocess != nil && !preprocess() {
			continue
		}

		// Dispatch to protocol handler
		handle()
	}
}

func (n *Node) onCBCDelivered(decision cbc.Decision) {
	block := &Block{}
	err := utils.Decode(decision.Data, block)
	block.RQC = decision.FinalSig
	block.BlockStatus = UnresolvedRQC
	if err != nil {
		n.Logger.Error("failed to decode block from CBC delivered data", "error", err)
		return
	}

	// Calculate dataSN
	dataSN := uint64(n.NodeNum)*block.Epoch + block.ProposerID

	// Record broadcast start time using block's timestamp
	n.stats.SetBroadcastStartTime(dataSN, block.Timestamp)

	// Store block in pending blocks
	n.receiveBlock(block.Epoch, block)

	// Check if this CBC delivery enables an ABA batch trigger.
	n.Lock.Lock()
	requests := n.collectABATriggerRequestsLocked(block.Epoch)
	n.Lock.Unlock()

	for _, req := range requests {
		abaInst := n.getOrCreateABAInstance(req.instanceHeight)
		abaInst.Propose(req.start, req.end, req.value)
	}
}

func (n *Node) collectABATriggerRequestsLocked(blockEpoch uint64) []abaStartRequest {
	if n.abaRowThreshold <= 0 {
		return nil
	}

	rowThreshold := uint64(n.abaRowThreshold)
	currentStart := (blockEpoch / rowThreshold) * rowThreshold
	currentEnd := currentStart + rowThreshold - 1
	requests := make([]abaStartRequest, 0, 2)

	if currentStart >= rowThreshold && n.isRQCQuorumReceivedForEveryHeightLocked(currentStart, currentEnd) {
		prevStart := currentStart - rowThreshold
		prevEnd := currentStart - 1
		requests = append(requests, n.scheduleABAForEpochRangeLocked(prevStart, prevEnd, n.isAllRQCReceivedInEpochRangeLocked(prevStart, prevEnd))...)
	}

	if n.isAllRQCReceivedInEpochRangeLocked(currentStart, currentEnd) {
		requests = append(requests, n.scheduleABAForEpochRangeLocked(currentStart, currentEnd, true)...)
	}

	return requests
}

func (n *Node) scheduleABAForEpochRangeLocked(startEpoch, endEpoch uint64, value bool) []abaStartRequest {
	firstDataSN := uint64(n.NodeNum) * startEpoch
	if n.abaStarted[firstDataSN] {
		return nil
	}

	agreementStartTime := time.Now().UnixNano()
	for epoch := startEpoch; epoch <= endEpoch; epoch++ {
		for i := 0; i < n.NodeNum; i++ {
			dataSN := uint64(n.NodeNum)*epoch + uint64(i)
			n.stats.SetAgreementStartTime(dataSN, agreementStartTime)
			n.abaStarted[dataSN] = true
		}
	}

	return []abaStartRequest{{
		instanceHeight: startEpoch,
		start:          uint64(n.NodeNum) * startEpoch,
		end:            uint64(n.NodeNum)*endEpoch + uint64(n.NodeNum) - 1,
		value:          value,
	}}
}

func (n *Node) isAllRQCReceivedLocked(blockHeight uint64) bool {
	return n.countReceivedRQCLocked(blockHeight) >= n.NodeNum
}

func (n *Node) isAllRQCReceivedInEpochRangeLocked(startEpoch, endEpoch uint64) bool {
	for epoch := startEpoch; epoch <= endEpoch; epoch++ {
		if !n.isAllRQCReceivedLocked(epoch) {
			return false
		}
	}
	return true
}

func (n *Node) isRQCQuorumReceivedForEveryHeightLocked(startEpoch, endEpoch uint64) bool {
	quorum := n.GetQuorumSize()
	for epoch := startEpoch; epoch <= endEpoch; epoch++ {
		if n.countReceivedRQCLocked(epoch) < quorum {
			return false
		}
	}
	return true
}

func (n *Node) countReceivedRQCLocked(blockHeight uint64) int {
	receivedCount := 0
	blocks := n.pendingBlocks[blockHeight]
	if blocks == nil {
		return receivedCount
	}
	for i := 0; i < n.NodeNum; i++ {
		if block, ok := blocks[uint64(i)]; ok && (block.BlockStatus == ResolvedRQC || block.BlockStatus == UnresolvedRQC) {
			receivedCount++
		}
	}
	return receivedCount
}

func (n *Node) CountReceivedRQC(startBlockHeight uint64, endBlockHeight uint64) int {
	n.Lock.RLock()
	defer n.Lock.RUnlock()

	count := 0
	for epoch := startBlockHeight; epoch <= endBlockHeight; epoch++ {
		count += n.countReceivedRQCLocked(epoch)
	}
	return count
}

func (n *Node) onABADecided(decision aba.Decision) {
	n.abaInstanceNum++

	if !decision.Value {
		if decision.Start == decision.End {
			// Single block case: mark as DQC (line 11-14 in Algorithm 5)
			n.markBlockAsDQC(decision.Start)
			n.Logger.Info("ABA decided false for blocks", "index", decision.Start)
		} else {
			// Multiple blocks: initiate binary search (line 16 in Algorithm 5)
			n.binarySearchABA(decision.Start, decision.End)
		}
		return
	}

	// ABA output 1: Mark all decided blocks as already fetched
	// (simulating immediate pull - skip actual pull request)
	n.Lock.Lock()
	for dataSN := decision.Start; dataSN <= decision.End; dataSN++ {
		epoch := dataSN / uint64(n.NodeNum)
		proposerID := dataSN % uint64(n.NodeNum)

		// Ensure map exists
		if n.pendingBlocks[epoch] == nil {
			n.pendingBlocks[epoch] = make(map[uint64]*Block)
		}

		// Mark existing Unknown blocks as UnresolvedRQC (simulating pull)
		if _, ok := n.pendingBlocks[epoch][proposerID]; !ok {
			// Create a placeholder block with status UnresolvedRQC for the decided block
			n.pendingBlocks[epoch][proposerID] = &Block{
				Proposer:    "node-" + fmt.Sprint(proposerID),
				ProposerID:  proposerID,
				Epoch:       epoch,
				BlockStatus: UnresolvedRQC,
				Timestamp:   time.Now().UnixNano(),
			}
		}

		if block, ok := n.pendingBlocks[epoch][proposerID]; ok && block.BlockStatus == Unknown {
			block.BlockStatus = UnresolvedRQC
		}
	}
	n.Lock.Unlock()

	// Process decided blocks immediately
	// Unknown blocks will be auto-created as DQC in processDecidedBlocks
	for dataSN := decision.Start; dataSN <= decision.End; dataSN++ {
		epoch := dataSN / uint64(n.NodeNum)
		proposerID := dataSN % uint64(n.NodeNum)
		n.processDecidedBlocks(epoch, proposerID, proposerID)
	}

	blockInterval := fmt.Sprintf("[%d,%d]", decision.Start, decision.End)
	n.Logger.Info("ABA decided true for blocks", "range", blockInterval)

}

// It splits the range [h0, h1] into two halves and initiates ABA' for each half
func (n *Node) binarySearchABA(h0, h1 uint64) {
	// Left half: [h0, mid]
	mid := (h0 + h1) / 2
	leftStart := h0
	leftEnd := mid

	// Right half: [mid+1, h1]
	rightStart := mid + 1
	rightEnd := h1

	// Check if all RQC received for left half and initiate ABA'
	leftAllRQC := n.isAllRQCInRange(leftStart, leftEnd)
	leftStartEpoch := leftStart / uint64(n.NodeNum)
	leftAbaInst := n.getOrCreateABAInstance(leftStartEpoch)
	leftAbaInst.Propose(leftStart, leftEnd, leftAllRQC)

	n.Logger.Debug("binary search ABA initiated",
		"left_range", fmt.Sprintf("[%d,%d]", leftStart, leftEnd),
		"left_allRQC", leftAllRQC)

	// Check if all RQC received for right half and initiate ABA'
	rightAllRQC := n.isAllRQCInRange(rightStart, rightEnd)
	rightStartEpoch := rightStart / uint64(n.NodeNum)
	rightAbaInst := n.getOrCreateABAInstance(rightStartEpoch)
	rightAbaInst.Propose(rightStart, rightEnd, rightAllRQC)

	n.Logger.Debug("binary search ABA initiated",
		"right_range", fmt.Sprintf("[%d,%d]", rightStart, rightEnd),
		"right_allRQC", rightAllRQC)
}

// isAllRQCInRange checks if all blocks in the dataSN range [start, end] have RQC
// This implements the IsAllRQC function in Algorithm 5 (line 25, 28)
func (n *Node) isAllRQCInRange(start, end uint64) bool {
	n.Lock.RLock()
	defer n.Lock.RUnlock()

	for dataSN := start; dataSN <= end; dataSN++ {
		epoch := dataSN / uint64(n.NodeNum)
		proposerID := dataSN % uint64(n.NodeNum)

		if blocks, ok := n.pendingBlocks[epoch]; ok {
			if block, ok := blocks[proposerID]; ok && (block.BlockStatus == ResolvedRQC || block.BlockStatus == UnresolvedRQC) {
				continue
			}
		}
		// Block not found or status is Unknown
		return false
	}
	return true
}

// markBlockAsDQC marks a single block as DQC when ABA decides 0 for a single block
func (n *Node) markBlockAsDQC(dataSN uint64) {
	epoch := dataSN / uint64(n.NodeNum)
	proposerID := dataSN % uint64(n.NodeNum)

	n.Lock.Lock()
	defer n.Lock.Unlock()

	// Ensure maps exist
	if n.pendingBlocks[epoch] == nil {
		n.pendingBlocks[epoch] = make(map[uint64]*Block)
	}

	// Create DQC block (data = ⊥, state = DQC)
	block := &Block{
		Proposer:    "",
		ProposerID:  proposerID,
		Epoch:       epoch,
		BlockStatus: ResolvedDQC,
		Timestamp:   time.Now().UnixNano(),
	}
	n.pendingBlocks[epoch][proposerID] = block

	// Process the decided block
	n.processDecidedBlockLocked(epoch, proposerID)

	n.Logger.Debug("marked block as DQC", "dataSN", dataSN, "epoch", epoch, "proposerID", proposerID)
}

// processDecidedBlockLocked processes a single decided block (caller must hold lock)
func (n *Node) processDecidedBlockLocked(epoch, proposerID uint64) {
	blockMap := n.pendingBlocks[epoch]
	if blockMap == nil {
		return
	}

	block := blockMap[proposerID]
	if block == nil {
		return
	}

	// Initialize ledger bucket lazily
	if n.ledger.Blocks[epoch] == nil {
		n.ledger.Blocks[epoch] = make(map[uint64]*Block)
		n.ledger.BlockStatus[epoch] = make(map[uint64]uint8)
	}

	// Commit block to ledger
	n.commitBlockLocked(epoch, block)

	// Cleanup from pending blocks
	delete(blockMap, proposerID)

	// Update ledger height and sliding window
	if n.ledger.H < epoch+1 {
		n.ledger.H = epoch + 1
		windowLimit := min(n.ledger.H+n.producerSpace-1, n.roundNumber+uint64(n.abaRowThreshold))
		if windowLimit > n.producerBroadcastMaxHeight {
			n.producerBroadcastMaxHeight = windowLimit
		}

		// Notify listeners (non-blocking)
		select {
		case n.nextHeight <- n.ledger.H:
		default:
		}
	}

	// Cleanup empty map
	if len(blockMap) == 0 {
		delete(n.pendingBlocks, epoch)
	}
}

// pullMissingBlocks broadcasts pull requests for any missing blocks and updates statistics
func (n *Node) pullMissingBlocks(Epoch, ProposerID_start, ProposerID_end uint64) {
	n.Lock.Lock()
	blockMap := n.pendingBlocks[Epoch]
	if blockMap == nil {
		blockMap = make(map[uint64]*Block)
		n.pendingBlocks[Epoch] = blockMap
	}

	var missingBlocks []uint64
	for idx := ProposerID_start; idx <= ProposerID_end; idx++ {
		block := blockMap[idx]
		if block == nil || block.BlockStatus == Unknown {
			missingBlocks = append(missingBlocks, idx)
		}
	}

	n.Lock.Unlock()

	// Broadcast pull requests for missing blocks
	for _, idx := range missingBlocks {
		n.Logger.Debug("pulling missing block", "height_k", Epoch, "height_i", idx)
		if err := n.broadcastPullRequest(Epoch, idx); err != nil {
			n.Logger.Error("failed to broadcast pull request", "error", err)
		}
	}
}

// processDecidedBlocks processes all blocks after ABA decision (including pulled blocks)
func (n *Node) processDecidedBlocks(Epoch, ProposerID_start, ProposerID_end uint64) {
	n.Lock.Lock()
	defer n.Lock.Unlock()

	blockMap := n.pendingBlocks[Epoch]
	if blockMap == nil {
		n.Logger.Debug("ABA decided with no pending blocks after pull", "height", Epoch)
		return
	}

	// Initialize ledger bucket lazily
	if n.ledger.Blocks[Epoch] == nil {
		n.ledger.Blocks[Epoch] = make(map[uint64]*Block)
		n.ledger.BlockStatus[Epoch] = make(map[uint64]uint8)
	}

	// Process each block in range
	for idx := ProposerID_start; idx <= ProposerID_end; idx++ {
		block := blockMap[idx]
		if block == nil {
			n.Logger.Warn("ABA decided missing block after pull attempt", "height", Epoch, "index", idx)
			block = &Block{
				ProposerID:  idx,
				Epoch:       Epoch,
				BlockStatus: ResolvedDQC,
				Timestamp:   time.Now().UnixNano(),
			}
		} else if block.BlockStatus == UnresolvedRQC {
			block.BlockStatus = ResolvedRQC
		}

		// Commit block to ledger using helper function (caller already holds lock)
		n.commitBlockLocked(Epoch, block)

		// Cleanup from pending blocks
		delete(blockMap, idx)
	}

	// Update ledger height and sliding window
	n.ledger.H = Epoch + 1
	windowLimit := min(n.ledger.H+n.producerSpace-1, n.roundNumber+uint64(n.abaRowThreshold))
	if windowLimit > n.producerBroadcastMaxHeight {
		n.producerBroadcastMaxHeight = windowLimit
	}

	// Notify listeners (non-blocking)
	select {
	case n.nextHeight <- n.ledger.H:
	default:
	}

	// Cleanup empty map
	if len(blockMap) == 0 {
		delete(n.pendingBlocks, Epoch)
	}
}

// handlePullRequest handles incoming pull requests
// upon pull(i, k):
//
//	B 闁?Ques[i][k].data
//	if Ques[i][k].state 闁?RQC and B 闁?闁?
//		then respond with (RQC, B)
//	else if Ques[i][k].state 闁?DQC and B 闁?闁?
//		then respond with (DQC, 闁?
func (n *Node) handlePullRequest(msg *PullRequestMsg) {
	n.Lock.RLock()
	defer n.Lock.RUnlock()

	k := msg.Epoch
	i := msg.ProposerID

	// First check the ledger (already committed blocks)
	if blocks, ok := n.ledger.Blocks[k]; ok {
		if block, ok := blocks[i]; ok && block != nil {
			// Block already in ledger - respond with RQC
			blockData, err := utils.Encode(block)
			if err != nil {
				n.Logger.Error("failed to encode block for pull response", "error", err)
				return
			}
			response := PullResponseMsg{
				Sender:       n.Name,
				ProposerID:   i,
				Epoch:        k,
				ResponseType: PullResponseRQC,
				BlockData:    blockData,
				RQC:          block.RQC,
			}
			go n.sendPullResponse(&response, msg.Sender)
			return
		}
	}

	// Check pending blocks
	if blocks, ok := n.pendingBlocks[k]; ok {
		if block, ok := blocks[i]; ok && block != nil {
			if block.BlockStatus == UnresolvedRQC || block.BlockStatus == ResolvedRQC {
				// Have block with RQC - respond with (RQC, B)
				blockData, err := utils.Encode(block)
				if err != nil {
					n.Logger.Error("failed to encode block for pull response", "error", err)
					return
				}
				response := PullResponseMsg{
					Sender:       n.Name,
					ProposerID:   i,
					Epoch:        k,
					ResponseType: PullResponseRQC,
					BlockData:    blockData,
					RQC:          block.RQC,
				}
				go n.sendPullResponse(&response, msg.Sender)
				return
			} else if block.BlockStatus == ResolvedDQC {
				// Have DQC with no data - respond with (DQC, 闁?
				response := PullResponseMsg{
					Sender:       n.Name,
					ProposerID:   i,
					Epoch:        k,
					ResponseType: PullResponseDQC,
					BlockData:    nil,
					RQC:          block.DQC,
				}
				go n.sendPullResponse(&response, msg.Sender)
				return
			}
		}
	}

	// Don't have the block - no response
	n.Logger.Debug("pull request received but block not available",
		"height_k", k, "height_i", i, "requester", msg.Sender)
}

// handlePullResponse handles incoming pull responses
func (n *Node) handlePullResponse(msg *PullResponseMsg) {
	k := msg.Epoch
	i := msg.ProposerID

	n.Lock.Lock()
	defer n.Lock.Unlock()

	// Skip if already in ledger
	if blocks, ok := n.ledger.Blocks[k]; ok {
		if _, ok := blocks[i]; ok {
			n.Logger.Debug("pull response received but block already in ledger",
				"height_k", k, "height_i", i, "from", msg.Sender)
			return
		}
	}

	// Skip if already have valid block in pending
	if blocks, ok := n.pendingBlocks[k]; ok {
		if block, ok := blocks[i]; ok && block != nil && block.BlockStatus != Unknown {
			n.Logger.Debug("pull response received but block already in pending",
				"height_k", k, "height_i", i, "from", msg.Sender)
			return
		}
	}

	if msg.ResponseType == PullResponseRQC && msg.BlockData != nil {
		// Received RQC response with block data
		block := &Block{}
		if err := utils.Decode(msg.BlockData, block); err != nil {
			n.Logger.Error("failed to decode block from pull response", "error", err)
			return
		}
		block.RQC = msg.RQC
		block.BlockStatus = UnresolvedRQC

		n.receiveBlock(k, block)
		n.Logger.Debug("received block via pull", "height_k", k, "height_i", i, "from", msg.Sender)

	} else if msg.ResponseType == PullResponseDQC {
		// Received DQC response - create dummy block
		block := &Block{
			Proposer:    "",
			ProposerID:  i,
			Epoch:       k,
			BlockStatus: ResolvedDQC,
			DQC:         msg.RQC,
		}

		n.receiveBlock(k, block)
		n.Logger.Debug("received DQC via pull", "height_k", k, "height_i", i, "from", msg.Sender)
	}
}
