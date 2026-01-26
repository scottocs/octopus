package octopus

import (
	"fmt"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
	"github.com/scottocs/octopus/common/utils"
)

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

	// Check if we should trigger ABA for multiple rows
	n.Lock.Lock()
	// Find the starting epoch for ABA (align to abaRowThreshold boundary)
	startEpoch := (block.Epoch / uint64(n.abaRowThreshold)) * uint64(n.abaRowThreshold)
	endEpoch := startEpoch + uint64(n.abaRowThreshold) - 1

	// Check if all rows in the range are complete
	allRowsComplete := true
	for epoch := startEpoch; epoch <= endEpoch; epoch++ {
		if !n.isAllRQCReceivedLocked(epoch) {
			allRowsComplete = false
			break
		}
	}

	// Check if ABA has already been started for this range
	abaAlreadyStarted := n.abaStarted[startEpoch]
	if allRowsComplete && !abaAlreadyStarted {
		// Mark as started before releasing lock
		n.abaStarted[startEpoch] = true
		// Record agreement start time for all blocks in these epochs
		agreementStartTime := time.Now().UnixNano()
		for epoch := startEpoch; epoch <= endEpoch; epoch++ {
			for i := 0; i < n.NodeNum; i++ {
				dataSN := uint64(n.NodeNum)*epoch + uint64(i)
				n.stats.SetAgreementStartTime(dataSN, agreementStartTime)
			}
		}
	}
	n.Lock.Unlock()

	if allRowsComplete && !abaAlreadyStarted {
		// start ABA for multiple block heights
		start := uint64(n.NodeNum) * startEpoch
		end := uint64(n.NodeNum)*endEpoch + uint64(n.QuorumNum) - 1

		// Get or create ABA instance (use startEpoch as the ABA identifier)
		abaInst := n.getOrCreateABAInstance(startEpoch)

		abaInst.Propose(start, end, true)
	}
}

func (n *Node) isAllRQCReceivedLocked(blockHeight uint64) bool {
	// Count how many valid RQCs we have received for this height
	receivedCount := 0
	for i := 0; i < n.NodeNum; i++ {
		if block, ok := n.pendingBlocks[blockHeight][uint64(i)]; ok && block.BlockStatus != Unknown {
			receivedCount++
		}
	}
	// We need at least n-f (quorum) blocks to proceed, not all n blocks
	// This allows the protocol to progress even when f nodes are faulty/silent
	return receivedCount >= n.QuorumNum
}

func (n *Node) onABADecided(decision aba.Decision) {
	startEpoch := decision.Start / uint64(n.NodeNum)
	endEpoch := decision.End / uint64(n.NodeNum)

	if !decision.Value {
		n.Logger.Info("ABA decided false for blocks", "startEpoch", startEpoch,
			"endEpoch", endEpoch)
		return
	}

	// Process all epochs in the range
	for epoch := startEpoch; epoch <= endEpoch; epoch++ {
		// For each epoch, process all proposers
		ProposerID_start := uint64(0)
		ProposerID_end := uint64(n.QuorumNum - 1)

		// Broadcast pull requests for any missing blocks
		n.pullMissingBlocks(epoch, ProposerID_start, ProposerID_end)
	}

	// Process decided blocks immediately (don't wait synchronously for pulls)
	// Pull responses will arrive asynchronously and update blocks in background
	for epoch := startEpoch; epoch <= endEpoch; epoch++ {
		// For each epoch, process all proposers
		ProposerID_start := uint64(0)
		ProposerID_end := uint64(n.QuorumNum - 1)

		n.processDecidedBlocks(epoch, ProposerID_start, ProposerID_end)
	}

	if n.Index == 0 {
		blockInterval := fmt.Sprintf("[%d,%d]", decision.Start, decision.End)
		n.Logger.Info("ABA decided true for blocks", "epoch", blockInterval)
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

	// Update statistics
	n.abaDecideTotal++
	if len(missingBlocks) == 0 {
		n.abaDecideAllReceived++
	}
	n.Lock.Unlock()

	// Broadcast pull requests for missing blocks
	for _, idx := range missingBlocks {
		n.Logger.Info("pulling missing block", "height_k", Epoch, "height_i", idx)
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
		n.Logger.Info("ABA decided with no pending blocks after pull", "height", Epoch)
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
	windowLimit := min(n.ledger.H+n.producerSpace-1, n.roundNumber)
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
	n.Logger.Info("pull request received but block not available",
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
			n.Logger.Info("pull response received but block already in ledger",
				"height_k", k, "height_i", i, "from", msg.Sender)
			return
		}
	}

	// Skip if already have valid block in pending
	if blocks, ok := n.pendingBlocks[k]; ok {
		if block, ok := blocks[i]; ok && block != nil && block.BlockStatus != Unknown {
			n.Logger.Info("pull response received but block already in pending",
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
		n.Logger.Info("received block via pull", "height_k", k, "height_i", i, "from", msg.Sender)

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
		n.Logger.Info("received DQC via pull", "height_k", k, "height_i", i, "from", msg.Sender)
	}
}
