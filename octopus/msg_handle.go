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
				// Calculate block height from DataSN before preprocessing so a
				// released CBC tombstone can reject late payloads without decoding.
				height := m.DataSN / uint64(n.NodeNum)
				cbcInst := n.getOrCreateCBCInstance(height)
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the VALMsg's signature", "instanceID", m.Cbcname,
						"sender", m.Proposer)
				}
				preprocess = func() bool {
					if cbcInst.IsReleased(m.DataSN) {
						return false
					}
					block := &Block{}
					if err := utils.Decode(m.Data, block); err != nil {
						n.Logger.Error("failed to decode block from VALMsg data", "error", err)
						return false
					}
					// Must acquire lock when modifying pendingBlocks to prevent data race
					n.Lock.Lock()
					if statusMap := n.ledger.BlockStatus[block.Epoch]; statusMap != nil && (statusMap[block.ProposerID] == ResolvedRQC || statusMap[block.ProposerID] == ResolvedDQC) {
						n.Lock.Unlock()
						return false
					}
					if _, ok := n.pendingBlocks[block.Epoch]; !ok {
						n.pendingBlocks[block.Epoch] = make(map[uint64]*Block)
					}
					n.pendingBlocks[block.Epoch][block.ProposerID] = block
					n.Lock.Unlock()
					return true
				}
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
				// Use Start as the ABA instance key (row-oriented: Start = row's first dataSN)
				abaInst := n.getOrCreateABAInstance(m.Start)
				handle = func() { go abaInst.HandleBVALMsg(&m) }
			}
		case ABA_AUXTag:
			if m, ok := msgWithSig.Msg.(aba.AUXMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the AUXMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				abaInst := n.getOrCreateABAInstance(m.Start)
				handle = func() { go abaInst.HandleAUXMsg(&m) }
			}
		case ABA_CONFTag:
			if m, ok := msgWithSig.Msg.(aba.CONFMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the CONFMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				abaInst := n.getOrCreateABAInstance(m.Start)
				handle = func() { go abaInst.HandleCONFMsg(&m) }
			}
		case ABA_COINSHARETag:
			if m, ok := msgWithSig.Msg.(aba.COINSHAREMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the COINSHAREMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				abaInst := n.getOrCreateABAInstance(m.Start)
				handle = func() { go abaInst.HandleCOINShare(&m) }
			}
		case ABA_DECIDETag:
			if m, ok := msgWithSig.Msg.(aba.DECIDEMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the DECIDEMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				abaInst := n.getOrCreateABAInstance(m.Start)
				handle = func() { go abaInst.HandleDECIDE(&m) }
			}
		case ABA_INITTag:
			if m, ok := msgWithSig.Msg.(aba.INITMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the INITMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				abaInst := n.getOrCreateABAInstance(m.Start)
				handle = func() { go abaInst.HandleINITMsg(&m) }
			}
		case ABA_FINISHTag:
			if m, ok := msgWithSig.Msg.(aba.FINISHMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify the FINISHMsg's signature", "instanceID", m.Abaname,
						"sender", m.Sender)
				}
				abaInst := n.getOrCreateABAInstance(m.Start)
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

// collectABATriggerRequestsLocked raises BatchReady for a root batch. A batch spans
// abaRowThreshold consecutive columns (epochs), with NodeNum blocks in each column.
// It is ready either when the whole batch has RQCs or when every column in the next
// batch has an RQC quorum, matching the optimistic path in the paper.
func (n *Node) collectABATriggerRequestsLocked(blockEpoch uint64) []abaStartRequest {
	if n.abaRowThreshold <= 0 {
		return nil
	}

	batchColumns := uint64(n.abaRowThreshold)
	currentStart := (blockEpoch / batchColumns) * batchColumns
	currentEnd := currentStart + batchColumns - 1
	requests := make([]abaStartRequest, 0, 2)

	// The current batch is the look-ahead window for the preceding batch.
	if currentStart >= batchColumns && n.isRQCQuorumReceivedForEveryEpochLocked(currentStart, currentEnd) {
		previousStart := currentStart - batchColumns
		previousEnd := currentStart - 1
		requests = append(requests, n.scheduleRootABAForEpochRangeLocked(
			previousStart,
			previousEnd,
			n.isAllRQCReceivedInEpochRangeLocked(previousStart, previousEnd),
		)...)
	}

	// A fully certified batch can take the optimistic path immediately.
	if n.isAllRQCReceivedInEpochRangeLocked(currentStart, currentEnd) {
		requests = append(requests, n.scheduleRootABAForEpochRangeLocked(currentStart, currentEnd, true)...)
	}

	return requests
}

func (n *Node) scheduleRootABAForEpochRangeLocked(startEpoch, endEpoch uint64, value bool) []abaStartRequest {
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
		instanceHeight: firstDataSN,
		start:          firstDataSN,
		end:            uint64(n.NodeNum)*endEpoch + uint64(n.NodeNum) - 1,
		value:          value,
	}}
}

func (n *Node) isAllRQCReceivedLocked(blockEpoch uint64) bool {
	return n.countReceivedRQCLocked(blockEpoch) >= n.NodeNum
}

func (n *Node) isAllRQCReceivedInEpochRangeLocked(startEpoch, endEpoch uint64) bool {
	for epoch := startEpoch; epoch <= endEpoch; epoch++ {
		if !n.isAllRQCReceivedLocked(epoch) {
			return false
		}
	}
	return true
}

func (n *Node) isRQCQuorumReceivedForEveryEpochLocked(startEpoch, endEpoch uint64) bool {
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

// onABADecided handles all three levels of the row-oriented consumer:
// one root batch, one segment per proposer row, and recursive row refinement.
func (n *Node) onABADecided(decision aba.Decision) {
	n.abaLock.Lock()
	n.abaInstanceNum++
	n.abaLock.Unlock()

	if !decision.Value {
		switch {
		case decision.Start == decision.End:
			// Only a singleton decision 0 produces a dummy block.
			n.markBlockAsDQC(decision.Start)
			n.Logger.Info("ABA decided false for block", "dataSN", decision.Start)
		case n.isRootBatchRange(decision.Start, decision.End):
			// A non-singleton root decision 0 starts all proposer rows in parallel.
			n.startABARequests(n.rowRequestsForRootBatch(decision.Start, decision.End))
			n.Logger.Info("root ABA decided false; started row ABAs",
				"start", decision.Start, "end", decision.End)
		case n.isRowSegmentRange(decision.Start, decision.End):
			// A non-singleton row decision 0 refines that row into two child segments.
			n.startABARequests(n.refineRowSegmentRequests(decision.Start, decision.End))
			n.Logger.Info("row ABA decided false; refined row segment",
				"start", decision.Start, "end", decision.End)
		default:
			n.Logger.Error("ABA decided an invalid octopus range",
				"start", decision.Start, "end", decision.End)
		}
		return
	}

	step := n.decisionRangeStep(decision.Start, decision.End)

	// ABA output true: record every covered block as normal, then expose only the
	// consecutively resolved prefix through AdvanceView.
	n.Lock.Lock()
	if n.resolvedBlocks == nil {
		n.resolvedBlocks = make(map[uint64]uint8)
	}
	for dataSN := decision.Start; dataSN <= decision.End; dataSN += step {
		epoch := dataSN / uint64(n.NodeNum)
		proposerID := dataSN % uint64(n.NodeNum)

		// Ensure map exists
		if n.pendingBlocks[epoch] == nil {
			n.pendingBlocks[epoch] = make(map[uint64]*Block)
		}

		// Mark existing Unknown blocks as UnresolvedRQC (simulating pull)
		if _, ok := n.pendingBlocks[epoch][proposerID]; !ok {
			n.pendingBlocks[epoch][proposerID] = &Block{
				Proposer:    "node-" + fmt.Sprint(proposerID),
				ProposerID:  proposerID,
				Epoch:       epoch,
				BlockStatus: ResolvedRQC,
				Timestamp:   time.Now().UnixNano(),
			}
		}

		n.pendingBlocks[epoch][proposerID].BlockStatus = ResolvedRQC
		n.resolvedBlocks[dataSN] = ResolvedRQC
	}
	n.advanceViewLocked()
	n.Lock.Unlock()

	n.Logger.Info("ABA decided true for range",
		"start", decision.Start, "end", decision.End, "step", step)
}

func (n *Node) startABARequests(requests []abaStartRequest) {
	for _, req := range requests {
		abaInst := n.getOrCreateABAInstance(req.instanceHeight)
		abaInst.Propose(req.start, req.end, req.value)
	}
}

// isRootBatchRange recognizes a complete set of consecutive columns. Root batch
// dataSNs are contiguous, start at proposer 0, and end at proposer NodeNum-1.
func (n *Node) isRootBatchRange(start, end uint64) bool {
	if n.NodeNum <= 0 || end <= start {
		return false
	}
	nodeNum := uint64(n.NodeNum)
	return start%nodeNum == 0 && end%nodeNum == nodeNum-1
}

// isRowSegmentRange recognizes one proposer's blocks across consecutive columns.
func (n *Node) isRowSegmentRange(start, end uint64) bool {
	if n.NodeNum <= 0 || end < start {
		return false
	}
	nodeNum := uint64(n.NodeNum)
	return start%nodeNum == end%nodeNum && (end-start)%nodeNum == 0
}

func (n *Node) decisionRangeStep(start, end uint64) uint64 {
	if end > start && n.isRowSegmentRange(start, end) {
		return uint64(n.NodeNum)
	}
	return 1
}

// rowRequestsForRootBatch creates one ABA request for every proposer row in a
// root batch that decided 0.
func (n *Node) rowRequestsForRootBatch(start, end uint64) []abaStartRequest {
	if !n.isRootBatchRange(start, end) {
		return nil
	}

	nodeNum := uint64(n.NodeNum)
	lastEpochStart := end - (nodeNum - 1)
	requests := make([]abaStartRequest, 0, n.NodeNum)
	for proposerID := uint64(0); proposerID < nodeNum; proposerID++ {
		rowStart := start + proposerID
		rowEnd := lastEpochStart + proposerID
		requests = append(requests, abaStartRequest{
			instanceHeight: rowStart,
			start:          rowStart,
			end:            rowEnd,
			value:          n.isAllRQCInRowRange(rowStart, rowEnd),
		})
	}
	return requests
}

// refineRowSegmentRequests bisects a failed row segment by column index and
// starts both deterministic children. Children remain strided by NodeNum.
func (n *Node) refineRowSegmentRequests(start, end uint64) []abaStartRequest {
	if start == end || !n.isRowSegmentRange(start, end) {
		return nil
	}

	nodeNum := uint64(n.NodeNum)
	blockCount := (end-start)/nodeNum + 1
	leftCount := (blockCount + 1) / 2
	leftEnd := start + (leftCount-1)*nodeNum
	rightStart := leftEnd + nodeNum

	return []abaStartRequest{
		{
			instanceHeight: start,
			start:          start,
			end:            leftEnd,
			value:          n.isAllRQCInRowRange(start, leftEnd),
		},
		{
			instanceHeight: rightStart,
			start:          rightStart,
			end:            end,
			value:          n.isAllRQCInRowRange(rightStart, end),
		},
	}
}

func (n *Node) isAllRQCInRowRange(start, end uint64) bool {
	if !n.isRowSegmentRange(start, end) {
		return false
	}

	n.Lock.RLock()
	defer n.Lock.RUnlock()

	nodeNum := uint64(n.NodeNum)
	for dataSN := start; dataSN <= end; dataSN += nodeNum {
		epoch := dataSN / nodeNum
		proposerID := dataSN % nodeNum
		blocks := n.pendingBlocks[epoch]
		block := blocks[proposerID]
		if block == nil || (block.BlockStatus != ResolvedRQC && block.BlockStatus != UnresolvedRQC) {
			return false
		}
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
	if n.resolvedBlocks == nil {
		n.resolvedBlocks = make(map[uint64]uint8)
	}
	n.resolvedBlocks[dataSN] = ResolvedDQC

	// A dummy is delivered only when every preceding dataSN has also resolved.
	n.advanceViewLocked()

	n.Logger.Debug("marked block as DQC", "dataSN", dataSN, "epoch", epoch, "proposerID", proposerID)
}

// advanceViewLocked delivers the longest consecutive prefix of resolved dataSNs.
// ABA instances may finish out of order; their results remain in resolvedBlocks
// until all preceding positions have been delivered. The caller must hold n.Lock.
func (n *Node) advanceViewLocked() {
	if n.NodeNum <= 0 {
		return
	}

	oldView := n.consumerView
	nodeNum := uint64(n.NodeNum)
	for {
		dataSN := n.consumerView
		status, resolved := n.resolvedBlocks[dataSN]
		if !resolved {
			break
		}

		epoch := dataSN / nodeNum
		proposerID := dataSN % nodeNum
		blockMap := n.pendingBlocks[epoch]
		if blockMap == nil {
			blockMap = make(map[uint64]*Block)
			n.pendingBlocks[epoch] = blockMap
		}

		block := blockMap[proposerID]
		switch status {
		case ResolvedRQC:
			if block == nil {
				block = &Block{
					Proposer:   "node-" + fmt.Sprint(proposerID),
					ProposerID: proposerID,
					Epoch:      epoch,
					Timestamp:  time.Now().UnixNano(),
				}
			}
			block.BlockStatus = ResolvedRQC
		case ResolvedDQC:
			if block == nil || block.BlockStatus != ResolvedDQC {
				block = &Block{
					ProposerID: proposerID,
					Epoch:      epoch,
					Timestamp:  time.Now().UnixNano(),
				}
			}
			block.BlockStatus = ResolvedDQC
		default:
			n.Logger.Error("invalid resolved block status", "dataSN", dataSN, "status", status)
			return
		}

		n.commitBlockLocked(epoch, block)
		delete(blockMap, proposerID)
		if len(blockMap) == 0 {
			delete(n.pendingBlocks, epoch)
		}
		delete(n.resolvedBlocks, dataSN)
		n.consumerView++
	}

	if n.consumerView == oldView {
		return
	}

	// ledger.H is the externally delivered epoch/column height. Keep at most
	// producerSpace columns ahead of this ordered prefix. ABA batches already
	// admitted to the window still execute independently and may finish out of
	// order; this is only backpressure against unbounded agreement concurrency.
	deliveredColumns := n.consumerView / nodeNum
	if deliveredColumns > n.ledger.H {
		n.ledger.H = deliveredColumns
		n.advanceProducerWindowLocked()
		n.pruneLedgerPayloadsLocked()

		select {
		case n.nextHeight <- n.ledger.H:
		default:
		}
	}

	n.Logger.Debug("advanced consumer view", "from", oldView, "to", n.consumerView)
}

// advanceProducerWindowLocked releases producer capacity only when the
// consecutively ordered column prefix advances. The caller must hold n.Lock.
func (n *Node) advanceProducerWindowLocked() {
	producerEnd := n.roundNumber + uint64(n.abaRowThreshold)
	admitted := min(n.ledger.H+n.producerSpace, producerEnd)
	if admitted > n.producerBroadcastLimit {
		n.producerBroadcastLimit = admitted
	}
}

// pruneLedgerPayloadsLocked bounds recovery memory without changing ledger
// status or statistics. Recent columns remain available to PULL; older payloads
// are dropped only after their complete column has been ordered.
func (n *Node) pruneLedgerPayloadsLocked() {
	if n.ledger.H <= n.payloadRetention {
		return
	}
	cutoff := n.ledger.H - n.payloadRetention
	for height := range n.ledger.Blocks {
		if height < cutoff {
			delete(n.ledger.Blocks, height)
		}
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

	// BlockStatus is retained after old ledger payloads are pruned, so use it as
	// the authoritative late-response tombstone.
	if statuses := n.ledger.BlockStatus[k]; statuses != nil &&
		(statuses[i] == ResolvedRQC || statuses[i] == ResolvedDQC) {
		n.Logger.Debug("pull response received but block already resolved",
			"height_k", k, "height_i", i, "from", msg.Sender)
		return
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
