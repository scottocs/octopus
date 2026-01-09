package octopus

import (
	"fmt"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
)

func (n *Node) HandleMsgLoop() {
	msgCh := n.trans.MsgChan()

	for msgWithSig := range msgCh {
		if n.isFaulty {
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
					n.logger.Error("fail to verify the VALMsg's signature", "instanceID", m.Cbcname,
						"sender", m.Proposer)
				}
				preprocess = func() bool {
					block := &Block{}
					if err := decode(m.Data, block); err != nil {
						n.logger.Error("failed to decode block from VALMsg data", "error", err)
						return false
					}
					// Must acquire lock when modifying pendingBlocks to prevent data race
					n.lock.Lock()
					if _, ok := n.pendingBlocks[block.BlockHeight_k]; !ok {
						n.pendingBlocks[block.BlockHeight_k] = make(map[uint64]*Block)
					}
					n.pendingBlocks[block.BlockHeight_k][block.BlockHeight_i] = block
					n.lock.Unlock()
					return true
				}
				// Calculate block height from DataSN
				height := m.DataSN / uint64(n.nodeNum)
				cbcInst := n.getOrCreateCBCInstance(height)
				handle = func() { go cbcInst.HandleCBCValMsg(n.privateKey, &m) }
			}
		case CBCEchoTag:
			if m, ok := msgWithSig.Msg.(cbc.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify the ECHOmsg's signature", "instanceID", m.Cbcname,
						"sender", m.Sender)
				}
				// Calculate block height from DataSN
				height := m.DataSN / uint64(n.nodeNum)
				cbcInst := n.getOrCreateCBCInstance(height)
				handle = func() { go cbcInst.HandleCBCEchoMsg(n.privateKey, &m) }
			}
		case CBCFinalTag:
			if m, ok := msgWithSig.Msg.(cbc.FINALMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify the READYmsg's signature", "instanceID", m.Cbcname,
						"sender", m.Sender)
				}
				// Calculate block height from DataSN
				height := m.DataSN / uint64(n.nodeNum)
				cbcInst := n.getOrCreateCBCInstance(height)
				handle = func() { go cbcInst.HandleCBCFinalMsg(&m) }
			}
		case ABA_BVALTag:
			if m, ok := msgWithSig.Msg.(aba.BVALMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify the BVALMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				// Calculate block height from Start
				height := m.Start / uint64(n.nodeNum)
				abaInst := n.getOrCreateABAInstance(height)
				handle = func() { go abaInst.HandleBVALMsg(&m) }
			}
		case ABA_AUXTag:
			if m, ok := msgWithSig.Msg.(aba.AUXMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify the AUXMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				// Calculate block height from Start
				height := m.Start / uint64(n.nodeNum)
				abaInst := n.getOrCreateABAInstance(height)
				handle = func() { go abaInst.HandleAUXMsg(&m) }
			}
		case ABA_CONFTag:
			if m, ok := msgWithSig.Msg.(aba.CONFMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify the CONFMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				// Calculate block height from Start
				height := m.Start / uint64(n.nodeNum)
				abaInst := n.getOrCreateABAInstance(height)
				handle = func() { go abaInst.HandleCONFMsg(&m) }
			}
		case ABA_COINSHARETag:
			if m, ok := msgWithSig.Msg.(aba.COINSHAREMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify the COINSHAREMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				// Calculate block height from Start
				height := m.Start / uint64(n.nodeNum)
				abaInst := n.getOrCreateABAInstance(height)
				handle = func() { go abaInst.HandleCOINShare(&m) }
			}
		case ABA_DECIDETag:
			if m, ok := msgWithSig.Msg.(aba.DECIDEMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify the DECIDEMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				// Calculate block height from Start
				height := m.Start / uint64(n.nodeNum)
				abaInst := n.getOrCreateABAInstance(height)
				handle = func() { go abaInst.HandleDECIDE(&m) }
			}
		case PullRequestTag:
			if m, ok := msgWithSig.Msg.(PullRequestMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify the PullRequestMsg's signature",
						"sender", m.Sender, "height_k", m.BlockHeight_k, "height_i", m.BlockHeight_i)
				}
				handle = func() { go n.handlePullRequest(&m) }
			}
		case PullResponseTag:
			if m, ok := msgWithSig.Msg.(PullResponseMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify the PullResponseMsg's signature",
						"sender", m.Sender, "height_k", m.BlockHeight_k, "height_i", m.BlockHeight_i)
				}
				handle = func() { go n.handlePullResponse(&m) }
			}
		}

		// If we didn't build a handler, skip this message
		if handle == nil {
			continue
		}

		// Centralized signature verification
		if !n.verifySigED25519(signer, msgWithSig.Msg, msgWithSig.Sig) {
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

// startCBCListener starts listening to CBC output for a specific block height
func (n *Node) startCBCListener(height uint64, cbcInst *cbc.ConsistentBroadcaster) {
	cbcDataCh := cbcInst.ReturnDataChan()
	for data := range cbcDataCh {
		n.onCBCDelivered(data)
	}
}

// startABAListener starts listening to ABA output for a specific block height
func (n *Node) startABAListener(height uint64, abaInst *aba.AsynchronousBinaryAgreement) {
	abaDecideCh := abaInst.ReturnDecisionChan()
	for decision := range abaDecideCh {
		n.onABADecided(decision)
	}
}

func (n *Node) onCBCDelivered(decision cbc.Decision) {
	block := &Block{}
	err := decode(decision.Data, block)
	block.RQC = decision.FinalSig
	block.BlockStatus = UnresolvedRQC
	if err != nil {
		n.logger.Error("failed to decode block from CBC delivered data", "error", err)
		return
	}

	n.lock.Lock()
	if _, ok := n.pendingBlocks[block.BlockHeight_k]; !ok {
		n.pendingBlocks[block.BlockHeight_k] = make(map[uint64]*Block)
	}
	n.pendingBlocks[block.BlockHeight_k][block.BlockHeight_i] = block
	allRQCReceived := n.isAllRQCReceivedLocked(block.BlockHeight_k)

	// Check if ABA has already been started for this height
	abaAlreadyStarted := n.abaStarted[block.BlockHeight_k]
	if allRQCReceived && !abaAlreadyStarted {
		// Mark as started before releasing lock
		n.abaStarted[block.BlockHeight_k] = true
	}
	n.lock.Unlock()

	if allRQCReceived && !abaAlreadyStarted {
		// start ABA for this block height
		start := uint64(n.nodeNum) * block.BlockHeight_k
		end := start + uint64(n.nodeNum) - 1

		// Get or create ABA instance (listener auto-started)
		abaInst := n.getOrCreateABAInstance(block.BlockHeight_k)

		if block.BlockHeight_k >= 98 {
			n.logger.Debug("proposing ABA", "height", block.BlockHeight_k, "start", start, "end", end, "node", n.name)
		}
		abaInst.Propose(start, end, true)
	}
}

func (n *Node) isAllRQCReceivedLocked(blockHeight uint64) bool {
	for i := 0; i < n.nodeNum; i++ {
		if block, ok := n.pendingBlocks[blockHeight][uint64(i)]; !ok || block.BlockStatus == Unknown {
			return false
		}
	}
	return true
}

func (n *Node) onABADecided(decision aba.Decision) {
	blockHeight_k := decision.Start / uint64(n.nodeNum)
	blockHeight_i_start := decision.Start % uint64(n.nodeNum)
	blockHeight_i_end := decision.End % uint64(n.nodeNum)

	if !decision.Value {
		n.logger.Info("ABA decided false for blocks", "height", blockHeight_k,
			"startIndex", blockHeight_i_start, "endIndex", blockHeight_i_end)
		return
	}

	// Broadcast pull requests for any missing blocks
	n.pullMissingBlocks(blockHeight_k, blockHeight_i_start, blockHeight_i_end)

	// Process all blocks (creating dummy blocks for any still missing)
	n.processDecidedBlocks(blockHeight_k, blockHeight_i_start, blockHeight_i_end)
}

// pullMissingBlocks broadcasts pull requests for any missing blocks
func (n *Node) pullMissingBlocks(blockHeight_k, blockHeight_i_start, blockHeight_i_end uint64) {
	n.lock.Lock()
	blockMap := n.pendingBlocks[blockHeight_k]
	if blockMap == nil {
		blockMap = make(map[uint64]*Block)
		n.pendingBlocks[blockHeight_k] = blockMap
	}

	var missingBlocks []uint64
	for idx := blockHeight_i_start; ; idx++ {
		block, ok := blockMap[idx]
		if !ok || block == nil || block.BlockStatus == Unknown {
			missingBlocks = append(missingBlocks, idx)
		}
		if idx == blockHeight_i_end {
			break
		}
	}
	n.lock.Unlock()

	// Broadcast pull requests for missing blocks
	for _, idx := range missingBlocks {
		n.logger.Info("pulling missing block", "height_k", blockHeight_k, "height_i", idx)
		if err := n.broadcastPullRequest(blockHeight_k, idx); err != nil {
			n.logger.Error("failed to broadcast pull request", "error", err)
		}
	}
}

// processDecidedBlocks processes all blocks after ABA decision (including pulled blocks)
func (n *Node) processDecidedBlocks(blockHeight_k, blockHeight_i_start, blockHeight_i_end uint64) {
	n.lock.Lock()
	blockMap, ok := n.pendingBlocks[blockHeight_k]
	if !ok || blockMap == nil {
		n.lock.Unlock()
		n.logger.Info("ABA decided with no pending blocks after pull", "height", blockHeight_k)
		return
	}

	// Process blocks and collect metrics within the lock
	var shouldUpdateWindow bool
	var windowLimit uint64
	var oldMax uint64

	for idx := blockHeight_i_start; ; idx++ {
		block, ok := blockMap[idx]
		if !ok || block == nil {
			n.logger.Warn("ABA decided missing block after pull attempt", "height", blockHeight_k, "index", idx)
			// Create a dummy block for missing data to allow progress
			block = &Block{
				Proposer:      "",
				BlockHeight_i: idx,
				BlockHeight_k: blockHeight_k,
				BlockStatus:   ResolvedDQC,
				Timestamp:     time.Now().UnixNano(),
			}
			blockMap[idx] = block
		}

		if block.BlockStatus == UnresolvedRQC {
			block.BlockStatus = ResolvedRQC
		}

		// add to ledger, creating bucket lazily
		if _, ok := n.ledger.blocks[blockHeight_k]; !ok {
			n.ledger.blocks[blockHeight_k] = make(map[uint64]*Block)
			n.ledger.blockStatus[blockHeight_k] = make(map[uint64]uint8)
		}

		n.ledger.blocks[blockHeight_k][idx] = block
		n.ledger.blockStatus[blockHeight_k][idx] = block.BlockStatus

		// record commit metrics for the resolved block (only for real blocks with timestamp)
		if block.Timestamp > 0 {
			commitAt := time.Now().UnixNano()
			latency := commitAt - block.Timestamp
			n.ledger.hList[idx] = blockHeight_k
			n.evaluation = append(n.evaluation, latency)
			n.commitTime = append(n.commitTime, commitAt)
		}

		// Update global ledger height and sliding window when all proposers at this height are done
		// This must happen regardless of whether the block exists to prevent window update deadlock
		if idx == uint64(n.nodeNum)-1 {
			n.ledger.h = blockHeight_k + 1
			// Sliding window: allow broadcasting up to ledger.h + producerSpace - 1
			windowLimit = n.ledger.h + n.producerSpace - 1
			if windowLimit > n.roundNumber {
				windowLimit = n.roundNumber
			}
			if windowLimit > n.producerBroadcastMaxHeight {
				oldMax = n.producerBroadcastMaxHeight
				n.producerBroadcastMaxHeight = windowLimit
				shouldUpdateWindow = true
			}
			// Try to notify the old-style RunLoopBlockEveryHeight if it's listening (non-blocking)
			select {
			case n.nextHeight <- n.ledger.h:
			default:
			}
		}

		delete(blockMap, idx)
		if sendMap, ok := n.blockSend[blockHeight_k]; ok {
			delete(sendMap, idx)
			if len(sendMap) == 0 {
				delete(n.blockSend, blockHeight_k)
			}
		}

		if idx == blockHeight_i_end {
			break
		}
	}

	// Clean up empty map before releasing lock
	if len(blockMap) == 0 {
		delete(n.pendingBlocks, blockHeight_k)
	}

	n.lock.Unlock()

	// Log after releasing the lock to minimize critical section
	if shouldUpdateWindow && (blockHeight_k >= 98 || windowLimit >= 98) {
		n.logger.Debug("update producerBroadcastMaxHeight", "from", oldMax, "to", windowLimit, "height", blockHeight_k, "ledger.h", blockHeight_k+1, "node", n.name)
	}
}

// handlePullRequest handles incoming pull requests
// upon pull(i, k):
//
//	B ← Ques[i][k].data
//	if Ques[i][k].state ≡ RQC and B ≠ ⊥
//		then respond with (RQC, B)
//	else if Ques[i][k].state ≡ DQC and B ≡ ⊥
//		then respond with (DQC, ⊥)
func (n *Node) handlePullRequest(msg *PullRequestMsg) {
	n.lock.RLock()
	defer n.lock.RUnlock()

	k := msg.BlockHeight_k
	i := msg.BlockHeight_i

	// First check the ledger (already committed blocks)
	if blocks, ok := n.ledger.blocks[k]; ok {
		if block, ok := blocks[i]; ok && block != nil {
			// Block already in ledger - respond with RQC
			blockData, err := encode(block)
			if err != nil {
				n.logger.Error("failed to encode block for pull response", "error", err)
				return
			}
			response := PullResponseMsg{
				Sender:        n.name,
				BlockHeight_i: i,
				BlockHeight_k: k,
				ResponseType:  PullResponseRQC,
				BlockData:     blockData,
				RQC:           block.RQC,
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
				blockData, err := encode(block)
				if err != nil {
					n.logger.Error("failed to encode block for pull response", "error", err)
					return
				}
				response := PullResponseMsg{
					Sender:        n.name,
					BlockHeight_i: i,
					BlockHeight_k: k,
					ResponseType:  PullResponseRQC,
					BlockData:     blockData,
					RQC:           block.RQC,
				}
				go n.sendPullResponse(&response, msg.Sender)
				return
			} else if block.BlockStatus == ResolvedDQC {
				// Have DQC with no data - respond with (DQC, ⊥)
				response := PullResponseMsg{
					Sender:        n.name,
					BlockHeight_i: i,
					BlockHeight_k: k,
					ResponseType:  PullResponseDQC,
					BlockData:     nil,
					RQC:           block.DQC,
				}
				go n.sendPullResponse(&response, msg.Sender)
				return
			}
		}
	}

	// Don't have the block - no response
	n.logger.Debug("pull request received but block not available",
		"height_k", k, "height_i", i, "requester", msg.Sender)
}

// handlePullResponse handles incoming pull responses
func (n *Node) handlePullResponse(msg *PullResponseMsg) {
	k := msg.BlockHeight_k
	i := msg.BlockHeight_i

	n.lock.Lock()
	defer n.lock.Unlock()

	// Skip if already in ledger
	if blocks, ok := n.ledger.blocks[k]; ok {
		if _, ok := blocks[i]; ok {
			return
		}
	}

	// Skip if already have valid block in pending
	if blocks, ok := n.pendingBlocks[k]; ok {
		if block, ok := blocks[i]; ok && block != nil && block.BlockStatus != Unknown {
			return
		}
	}

	if msg.ResponseType == PullResponseRQC && msg.BlockData != nil {
		// Received RQC response with block data
		block := &Block{}
		if err := decode(msg.BlockData, block); err != nil {
			n.logger.Error("failed to decode block from pull response", "error", err)
			return
		}
		block.RQC = msg.RQC
		block.BlockStatus = UnresolvedRQC

		if _, ok := n.pendingBlocks[k]; !ok {
			n.pendingBlocks[k] = make(map[uint64]*Block)
		}
		n.pendingBlocks[k][i] = block
		n.logger.Debug("received block via pull", "height_k", k, "height_i", i, "from", msg.Sender)

	} else if msg.ResponseType == PullResponseDQC {
		// Received DQC response - create dummy block
		block := &Block{
			Proposer:      "",
			BlockHeight_i: i,
			BlockHeight_k: k,
			BlockStatus:   ResolvedDQC,
			DQC:           msg.RQC,
		}

		if _, ok := n.pendingBlocks[k]; !ok {
			n.pendingBlocks[k] = make(map[uint64]*Block)
		}
		n.pendingBlocks[k][i] = block
		n.logger.Debug("received DQC via pull", "height_k", k, "height_i", i, "from", msg.Sender)
	}
}

// pullKey generates a unique key for pull tracking
func pullKey(k, i uint64) string {
	return fmt.Sprintf("%d_%d", k, i)
}
