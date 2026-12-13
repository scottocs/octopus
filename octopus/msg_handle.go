package octopus

import (
	"bytes"
	"errors"
	"github.com/scottocs/octopus/conn"
	"sort"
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
	root           bool
}

// hasRQCPayload distinguishes a certified block carrying the real proposal
// from an unresolved tombstone. Empty RQC-shaped blocks must never stand in for
// PULL recovery.
func hasRQCPayload(block *Block) bool {
	if block == nil || len(block.Transactions) == 0 {
		return false
	}
	return block.BlockStatus == ResolvedRQC || block.BlockStatus == UnresolvedRQC
}

func hasRQCCertificate(block *Block) bool {
	if block == nil || len(block.RQC) == 0 {
		return false
	}
	return block.BlockStatus == ResolvedRQC || block.BlockStatus == UnresolvedRQC
}

// canonicalProposalData reconstructs the exact block representation originally
// covered by CBC. RQC/DQC metadata is appended only after certification.
func canonicalProposalData(block *Block) ([]byte, error) {
	if block == nil {
		return nil, errors.New("nil block")
	}
	proposal := *block
	proposal.BlockStatus = Unknown
	proposal.RQC = nil
	proposal.DQC = nil
	return encodeProposal(&proposal)
}

func (n *Node) HandleMsgLoop() {
	msgCh := n.Trans.MsgChan()

	for raw := range msgCh {
		messages := []conn.MsgWithSig{raw}
		if n.abaTransport != nil {
			var err error
			messages, err = n.abaTransport.Expand(raw)
			if err != nil {
				continue
			}
		}
		for _, msgWithSig := range messages {
			if n.IsFaulty {
				continue
			}
			// ED25519 verification and RpcType-based dispatch
			var signer string
			var preprocess func() bool
			var handle func()
			var onVerifyFail func()
			var abaRangeStart, abaRangeEnd uint64
			var isABAMessage bool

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
						if err := decodeProposal(m.Data, block); err != nil {
							n.Logger.Error("failed to decode block from VALMsg data", "error", err)
							return false
						}
						proposerID, knownProposer := n.ClusterIndex[block.Proposer]
						if !knownProposer || block.Epoch != height ||
							uint64(n.NodeNum)*block.Epoch+block.ProposerID != m.DataSN ||
							block.Proposer != m.Proposer || proposerID != block.ProposerID {
							n.Logger.Error("VALMsg block identity does not match its CBC envelope",
								"DataSN", m.DataSN, "proposer", m.Proposer)
							return false
						}
						// Do not expose an unverified VAL payload to Ready or PULL. The CBC
						// data channel installs it only after it matches a valid FINAL digest.
						n.Lock.RLock()
						if statusMap := n.ledger.BlockStatus[block.Epoch]; statusMap != nil && (statusMap[block.ProposerID] == ResolvedRQC || statusMap[block.ProposerID] == ResolvedDQC) {
							n.Lock.RUnlock()
							return false
						}
						n.Lock.RUnlock()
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
					handle = func() { go cbcInst.HandleCBCFinalMsg(n.PrivateKey, &m) }
				}
			case ABA_BVALTag:
				if m, ok := msgWithSig.Msg.(aba.BVALMsg); ok {
					abaRangeStart, abaRangeEnd, isABAMessage = m.Start, m.End, true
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
					abaRangeStart, abaRangeEnd, isABAMessage = m.Start, m.End, true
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
					abaRangeStart, abaRangeEnd, isABAMessage = m.Start, m.End, true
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
					abaRangeStart, abaRangeEnd, isABAMessage = m.Start, m.End, true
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
					abaRangeStart, abaRangeEnd, isABAMessage = m.Start, m.End, true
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
					abaRangeStart, abaRangeEnd, isABAMessage = m.Start, m.End, true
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
					abaRangeStart, abaRangeEnd, isABAMessage = m.Start, m.End, true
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
			if (msgWithSig.VerifiedSender == "" || msgWithSig.VerifiedSender != signer) && !n.VerifySigED25519(signer, msgWithSig.Msg, msgWithSig.Sig) {
				if onVerifyFail != nil {
					onVerifyFail()
				}
				continue
			}
			// A node can join an ABA solely from a remote message before its local
			// CBC progress calls Propose. Record that first authenticated participation
			// as the agreement start for every block covered by the ABA range.
			if isABAMessage {
				n.recordAgreementStartForRange(abaRangeStart, abaRangeEnd)
			}

			// Optional preprocessing (e.g., decode VAL block and cache)
			if preprocess != nil && !preprocess() {
				continue
			}

			// Dispatch to protocol handler
			handle()
		}
	}
}

func (n *Node) recordAgreementStartForRange(start, end uint64) {
	if n.NodeNum <= 0 || end < start {
		return
	}
	rangeID := aba.ABAInstanceID{Start: start, End: end}
	n.abaLock.Lock()
	if n.agreementRanges == nil {
		n.agreementRanges = make(map[aba.ABAInstanceID]bool)
	}
	if n.agreementRanges[rangeID] {
		n.abaLock.Unlock()
		return
	}
	n.agreementRanges[rangeID] = true
	n.abaLock.Unlock()

	startedAt := time.Now().UnixNano()
	step := n.decisionRangeStep(start, end)
	measurementEnd := n.roundNumber * uint64(n.NodeNum)
	for dataSN := start; dataSN <= end; dataSN += step {
		if dataSN < measurementEnd {
			n.stats.SetAgreementStartTime(dataSN, startedAt)
		}
		if end-dataSN < step {
			break
		}
	}
}

func (n *Node) onCBCCertified(cert cbc.Certificate) {
	proposerID, ok := n.ClusterIndex[cert.Proposer]
	if !ok || cert.DataSN%uint64(n.NodeNum) != proposerID {
		n.Logger.Error("CBC certificate has an invalid proposer identity",
			"DataSN", cert.DataSN, "proposer", cert.Proposer)
		return
	}
	epoch := cert.DataSN / uint64(n.NodeNum)

	n.Lock.Lock()
	if n.rqcDigests == nil {
		n.rqcDigests = make(map[uint64][]byte)
	}
	if previous := n.rqcDigests[cert.DataSN]; len(previous) > 0 && !bytes.Equal(previous, cert.DataHash) {
		n.Lock.Unlock()
		n.Logger.Error("conflicting CBC certificate digest", "DataSN", cert.DataSN)
		return
	}
	n.rqcDigests[cert.DataSN] = append([]byte(nil), cert.DataHash...)
	if n.pendingBlocks[epoch] == nil {
		n.pendingBlocks[epoch] = make(map[uint64]*Block)
	}
	block := n.pendingBlocks[epoch][proposerID]
	if block == nil {
		block = &Block{
			Proposer:    cert.Proposer,
			ProposerID:  proposerID,
			Epoch:       epoch,
			BlockStatus: UnresolvedRQC,
		}
		n.pendingBlocks[epoch][proposerID] = block
	}
	block.RQC = append([]byte(nil), cert.FinalSig...)
	block.BlockStatus = UnresolvedRQC
	requests := n.collectABATriggerRequestsLocked(epoch)
	n.Lock.Unlock()

	n.stats.SetBroadcastEndTimeIfAbsent(cert.DataSN, time.Now().UnixNano())
	n.startABARequests(requests)
}

func (n *Node) onCBCDelivered(decision cbc.Decision) {
	block := &Block{}
	if err := decodeProposal(decision.Data, block); err != nil {
		n.Logger.Error("failed to decode block from CBC delivered data", "error", err)
		return
	}
	if !bytes.Equal(utils.GenMsgHashSum(decision.Data), decision.DataHash) {
		n.Logger.Error("CBC delivered payload does not match its certificate", "DataSN", decision.DataSN)
		return
	}
	if uint64(n.NodeNum)*block.Epoch+block.ProposerID != decision.DataSN {
		n.Logger.Error("CBC delivered payload has an invalid DataSN", "DataSN", decision.DataSN)
		return
	}
	block.RQC = append([]byte(nil), decision.FinalSig...)
	block.BlockStatus = UnresolvedRQC

	// Calculate dataSN
	dataSN := uint64(n.NodeNum)*block.Epoch + block.ProposerID

	// Record broadcast start time using block's timestamp
	n.stats.SetBroadcastStartTime(dataSN, block.Timestamp)

	n.Lock.Lock()
	if n.rqcDigests == nil {
		n.rqcDigests = make(map[uint64][]byte)
	}
	n.rqcDigests[dataSN] = append([]byte(nil), decision.DataHash...)
	n.Lock.Unlock()

	// Store the verified payload. Certificate delivery separately drives Ready.
	n.receiveBlock(block.Epoch, block)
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
	if n.rootOnlyBestCase {
		// Preserve the normal root-window eligibility rules, but force every
		// eligible root input to true. This isolates the root ABA fast path while
		// keeping the same look-ahead schedule as the production algorithm.
		if currentStart >= batchColumns && n.isRQCQuorumReceivedForEveryEpochLocked(currentStart, currentEnd) {
			previousStart := currentStart - batchColumns
			previousEnd := currentStart - 1
			requests = append(requests, n.scheduleRootABAForEpochRangeLocked(
				previousStart,
				previousEnd,
				true,
			)...)
		}
		if n.isAllRQCReceivedInEpochRangeLocked(currentStart, currentEnd) {
			requests = append(requests, n.scheduleRootABAForEpochRangeLocked(
				currentStart,
				currentEnd,
				true,
			)...)
		}
		return requests
	}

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
	for epoch := startEpoch; epoch <= endEpoch; epoch++ {
		for i := 0; i < n.NodeNum; i++ {
			dataSN := uint64(n.NodeNum)*epoch + uint64(i)
			n.abaStarted[dataSN] = true
		}
	}

	return []abaStartRequest{{
		instanceHeight: firstDataSN,
		start:          firstDataSN,
		end:            uint64(n.NodeNum)*endEpoch + uint64(n.NodeNum) - 1,
		value:          value,
		root:           true,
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
		if block, ok := blocks[uint64(i)]; ok && hasRQCCertificate(block) {
			receivedCount++
		}
	}
	return receivedCount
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
			n.diagnostics.rootDecisionFalse.Add(1)
			if n.rootOnlyBestCase {
				n.Logger.Error("root-only best-case invariant violated: root ABA decided false",
					"start", decision.Start, "end", decision.End)
				return
			}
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

	// ABA output true: record every locally available block as normal. A true
	// decision certifies the logical slot, but it does not prove that this node
	// already has the payload. Missing payloads must be recovered before ordered
	// delivery so correct nodes commit the same transaction set.
	type missingRQC struct {
		epoch      uint64
		proposerID uint64
	}
	missing := make([]missingRQC, 0)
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

		block := n.pendingBlocks[epoch][proposerID]
		if !hasRQCPayload(block) {
			// Keep an explicit unresolved tombstone so later out-of-order ABA
			// decisions cannot advance across this slot. The real block will
			// promote it to ResolvedRQC in receiveBlock.
			n.resolvedBlocks[dataSN] = UnresolvedRQC
			missing = append(missing, missingRQC{epoch: epoch, proposerID: proposerID})
			continue
		}

		block.BlockStatus = ResolvedRQC
		n.resolvedBlocks[dataSN] = ResolvedRQC
	}
	n.advanceViewLocked()
	n.Lock.Unlock()
	n.diagnostics.missingAfterTrue.Add(uint64(len(missing)))

	for _, ref := range missing {
		go n.pullMissingBlocks(ref.epoch, ref.proposerID, ref.proposerID)
	}

	n.Logger.Info("ABA decided true for range",
		"start", decision.Start, "end", decision.End, "step", step)
}

// startABARequests reserves exactly one local input per range. Waiting for one
// missing range never blocks another range whose certificates are ready.
func (n *Node) startABARequests(requests []abaStartRequest) {
	for _, req := range requests {
		id := aba.ABAInstanceID{Start: req.start, End: req.end}
		n.abaLock.Lock()
		if n.abaLocalInputs == nil {
			n.abaLocalInputs = make(map[aba.ABAInstanceID]bool)
		}
		if n.abaLocalInputs[id] {
			n.abaLock.Unlock()
			continue
		}
		n.abaLocalInputs[id] = true
		n.abaLock.Unlock()
		request := req
		if request.value || n.abaInputZeroDelay <= 0 {
			n.submitABAInput(request)
			continue
		}
		time.AfterFunc(n.abaInputZeroDelay, func() { n.submitABAInput(request) })
	}
}

func (n *Node) submitABAInput(req abaStartRequest) {
	// Recheck only a tentative 0. The normal true path and the explicit best-case
	// experiment retain their immediate true inputs.
	if !req.value {
		req.value = n.hasRQCsForABARequest(req)
	}
	inst := n.getOrCreateABAInstance(req.instanceHeight)
	if inst.IsReleased(req.start, req.end) {
		return
	}
	if req.root {
		if req.value {
			n.diagnostics.rootInputTrue.Add(1)
		} else {
			n.diagnostics.rootInputFalse.Add(1)
		}
	}
	// This is actual local ABA participation. Remote authenticated participation
	// may already have recorded an earlier start; its timestamp is retained.
	n.recordAgreementStartForRange(req.start, req.end)
	inst.Propose(req.start, req.end, req.value)
}

func (n *Node) hasRQCsForABARequest(req abaStartRequest) bool {
	if n.NodeNum <= 0 || req.end < req.start {
		return false
	}
	n.Lock.RLock()
	defer n.Lock.RUnlock()
	step := n.decisionRangeStep(req.start, req.end)
	nodeNum := uint64(n.NodeNum)
	for sn := req.start; ; sn += step {
		if !hasRQCCertificate(n.pendingBlocks[sn/nodeNum][sn%nodeNum]) {
			return false
		}
		if req.end-sn < step {
			return true
		}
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
	n.diagnostics.rowABAStarts.Add(uint64(len(requests)))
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

	requests := []abaStartRequest{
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
	n.diagnostics.refinementABAStarts.Add(uint64(len(requests)))
	return requests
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
		if !hasRQCCertificate(block) {
			return false
		}
	}
	return true
}

// markBlockAsDQC marks a single block as DQC when ABA decides 0 for a single block
func (n *Node) markBlockAsDQC(dataSN uint64) {
	n.diagnostics.dqcBlocks.Add(1)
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
		if status == UnresolvedRQC {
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
			if !hasRQCPayload(block) {
				// Preserve the ordered prefix and require the missing payload to be
				// recovered through PULL. Never manufacture a committed RQC block.
				n.resolvedBlocks[dataSN] = UnresolvedRQC
				n.Logger.Warn("resolved RQC is missing its payload; starting PULL recovery",
					"dataSN", dataSN, "epoch", epoch, "proposerID", proposerID)
				go n.startPullRecovery(epoch, proposerID)
				return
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

		if dataSN < n.roundNumber*uint64(n.NodeNum) {
			n.recordResolutionLocked(dataSN, status, block)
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

const (
	pullInitialDelay  = 250 * time.Millisecond
	pullRetryInterval = time.Second
)

// pullRecoveryCandidates ranks peers by their likelihood of retaining a
// proposal. The original proposer is authoritative and therefore first. A peer
// that recently recovered another height from the same proposer is next; the
// remaining active peers are deterministically rotated by dataSN so concurrent
// recoveries do not all hit the same fallback node.
func (n *Node) pullRecoveryCandidates(dataSN, proposerID uint64) []string {
	n.Lock.RLock()
	preferred := n.pullPreferredPeers[proposerID]
	n.Lock.RUnlock()

	byIndex := make([]string, 0, len(n.ClusterAddr))
	for name := range n.ClusterAddr {
		if name != n.Name {
			byIndex = append(byIndex, name)
		}
	}
	sort.Slice(byIndex, func(i, j int) bool {
		return n.ClusterIndex[byIndex[i]] < n.ClusterIndex[byIndex[j]]
	})
	if len(byIndex) == 0 {
		return nil
	}

	ordered := make([]string, 0, len(byIndex))
	seen := make(map[string]bool, len(byIndex))
	appendIfActive := func(name string) {
		if name == "" || name == n.Name || seen[name] {
			return
		}
		if _, active := n.ClusterAddr[name]; !active {
			return
		}
		seen[name] = true
		ordered = append(ordered, name)
	}

	for name, index := range n.ClusterIndex {
		if uint64(index) == proposerID {
			appendIfActive(name)
			break
		}
	}
	appendIfActive(preferred)

	offset := int(dataSN % uint64(len(byIndex)))
	for step := range byIndex {
		appendIfActive(byIndex[(offset+step)%len(byIndex)])
	}
	return ordered
}

func (n *Node) pullRecoveryFanout(attempt, candidates int) int {
	if candidates <= 0 {
		return 0
	}
	width := 1
	for step := 1; step < attempt && width < candidates; step++ {
		width *= 2
	}
	// An RQC has at least n-f holders, so f+1 distinct candidates guarantee
	// intersection even if the proposer and the first fallbacks are unavailable.
	capWidth := n.GetFaultyNum() + 1
	if capWidth < 1 {
		capWidth = 1
	}
	if width > capWidth {
		width = capWidth
	}
	if width > candidates {
		width = candidates
	}
	return width
}

// pullMissingBlocks starts one deduplicated recovery loop for every missing
// block. A single request is not sufficient: the first recipient may receive
// it before any correct peer has retained the payload.
func (n *Node) pullMissingBlocks(Epoch, ProposerID_start, ProposerID_end uint64) {
	for idx := ProposerID_start; idx <= ProposerID_end; idx++ {
		n.startPullRecovery(Epoch, idx)
		if idx == ^uint64(0) {
			break
		}
	}
}

func (n *Node) pullRecoveryNeededLocked(dataSN, epoch, proposerID uint64) bool {
	if statuses := n.ledger.BlockStatus[epoch]; statuses != nil &&
		(statuses[proposerID] == ResolvedRQC || statuses[proposerID] == ResolvedDQC) {
		return false
	}
	if n.resolvedBlocks[dataSN] != UnresolvedRQC {
		return false
	}
	return !hasRQCPayload(n.pendingBlocks[epoch][proposerID])
}

func (n *Node) startPullRecovery(epoch, proposerID uint64) {
	if n.Trans == nil || n.NodeNum <= 0 {
		return
	}
	dataSN := epoch*uint64(n.NodeNum) + proposerID

	n.Lock.Lock()
	if n.pullRecoveries == nil {
		n.pullRecoveries = make(map[uint64]bool)
	}
	if n.pullRecoveries[dataSN] || !n.pullRecoveryNeededLocked(dataSN, epoch, proposerID) {
		n.Lock.Unlock()
		return
	}
	n.pullRecoveries[dataSN] = true
	n.Lock.Unlock()

	go n.runPullRecovery(dataSN, epoch, proposerID)
}

func (n *Node) runPullRecovery(dataSN, epoch, proposerID uint64) {
	initialTimer := time.NewTimer(pullInitialDelay)
	<-initialTimer.C
	ticker := time.NewTicker(pullRetryInterval)
	defer ticker.Stop()
	defer func() {
		n.Lock.Lock()
		delete(n.pullRecoveries, dataSN)
		n.Lock.Unlock()
	}()

	attempts := 0
	candidates := n.pullRecoveryCandidates(dataSN, proposerID)
	n.Logger.Debug("started PULL recovery",
		"dataSN", dataSN, "epoch", epoch, "proposerID", proposerID)
	for {
		n.Lock.RLock()
		needed := n.pullRecoveryNeededLocked(dataSN, epoch, proposerID)
		n.Lock.RUnlock()
		if !needed {
			n.Logger.Debug("completed PULL recovery",
				"dataSN", dataSN, "epoch", epoch, "proposerID", proposerID,
				"attempts", attempts)
			return
		}

		attempts++
		n.diagnostics.pullAttempts.Add(1)
		fanout := n.pullRecoveryFanout(attempts, len(candidates))
		n.Logger.Debug("pulling missing block",
			"height_k", epoch, "height_i", proposerID, "attempt", attempts,
			"fanout", fanout)
		for _, target := range candidates[:fanout] {
			if err := n.sendPullRequest(epoch, proposerID, target); err != nil {
				n.Logger.Warn("failed to send pull request",
					"height_k", epoch, "height_i", proposerID,
					"attempt", attempts, "target", target, "error", err)
			}
		}

		<-ticker.C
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

	// First check the ledger (already committed blocks).
	if blocks, ok := n.ledger.Blocks[k]; ok {
		if block, ok := blocks[i]; ok && block != nil {
			switch block.BlockStatus {
			case ResolvedRQC:
				if !hasRQCPayload(block) {
					break
				}
				blockData, err := canonicalProposalData(block)
				if err != nil {
					n.Logger.Error("failed to encode block for pull response", "error", err)
					return
				}
				dataSN := uint64(n.NodeNum)*k + i
				dataHash := n.rqcDigests[dataSN]
				if len(dataHash) == 0 {
					dataHash = utils.GenMsgHashSum(blockData)
				}
				response := PullResponseMsg{
					Sender:       n.Name,
					ProposerID:   i,
					Epoch:        k,
					ResponseType: PullResponseRQC,
					BlockData:    blockData,
					DataHash:     append([]byte(nil), dataHash...),
					RQC:          block.RQC,
				}
				go n.sendPullResponse(&response, msg.Sender)
				return
			case ResolvedDQC:
				response := PullResponseMsg{
					Sender:       n.Name,
					ProposerID:   i,
					Epoch:        k,
					ResponseType: PullResponseDQC,
					RQC:          block.DQC,
				}
				go n.sendPullResponse(&response, msg.Sender)
				return
			}
		}
	}

	// Check pending blocks
	if blocks, ok := n.pendingBlocks[k]; ok {
		if block, ok := blocks[i]; ok && block != nil {
			if hasRQCPayload(block) {
				// Have block with RQC - respond with (RQC, B)
				blockData, err := canonicalProposalData(block)
				if err != nil {
					n.Logger.Error("failed to encode block for pull response", "error", err)
					return
				}
				dataSN := uint64(n.NodeNum)*k + i
				dataHash := n.rqcDigests[dataSN]
				if len(dataHash) == 0 {
					dataHash = utils.GenMsgHashSum(blockData)
				}
				response := PullResponseMsg{
					Sender:       n.Name,
					ProposerID:   i,
					Epoch:        k,
					ResponseType: PullResponseRQC,
					BlockData:    blockData,
					DataHash:     append([]byte(nil), dataHash...),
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
	dataSN := uint64(n.NodeNum)*k + i

	// BlockStatus is retained after old ledger payloads are pruned, so use it as
	// the authoritative late-response tombstone.
	n.Lock.RLock()
	if statuses := n.ledger.BlockStatus[k]; statuses != nil &&
		(statuses[i] == ResolvedRQC || statuses[i] == ResolvedDQC) {
		n.Lock.RUnlock()
		n.Logger.Debug("pull response received but block already resolved",
			"height_k", k, "height_i", i, "from", msg.Sender)
		return
	}

	// Skip if CBC or an earlier pull already supplied a certified block.
	if blocks, ok := n.pendingBlocks[k]; ok {
		if block, ok := blocks[i]; ok && hasRQCPayload(block) {
			n.Lock.RUnlock()
			n.Logger.Debug("pull response received but block already in pending",
				"height_k", k, "height_i", i, "from", msg.Sender)
			return
		}
	}
	waitingForRQC := n.resolvedBlocks[dataSN] == UnresolvedRQC
	n.Lock.RUnlock()
	if !waitingForRQC {
		return
	}

	if msg.ResponseType == PullResponseRQC && msg.BlockData != nil {
		if len(msg.DataHash) == 0 || !bytes.Equal(utils.GenMsgHashSum(msg.BlockData), msg.DataHash) {
			n.Logger.Error("pull response payload does not match its certified digest",
				"height_k", k, "height_i", i, "from", msg.Sender)
			return
		}
		// Received RQC response with block data
		block := &Block{}
		if err := decodeProposal(msg.BlockData, block); err != nil {
			n.Logger.Error("failed to decode block from pull response", "error", err)
			return
		}
		proposerID, knownProposer := n.ClusterIndex[block.Proposer]
		if !knownProposer || proposerID != i || block.Epoch != k || block.ProposerID != i || len(block.Transactions) == 0 {
			n.Logger.Error("invalid block in pull response",
				"height_k", k, "height_i", i, "from", msg.Sender)
			return
		}
		n.Lock.RLock()
		knownDigest := n.rqcDigests[dataSN]
		n.Lock.RUnlock()
		if len(knownDigest) > 0 && !bytes.Equal(knownDigest, msg.DataHash) {
			n.Logger.Error("pull response conflicts with the locally certified digest",
				"height_k", k, "height_i", i, "from", msg.Sender)
			return
		}
		if n.useThresholdCrypto {
			cbcInst := n.getOrCreateCBCInstance(k)
			if err := cbcInst.VerifyCertificate(block.Proposer, dataSN, msg.DataHash, msg.RQC); err != nil {
				n.Logger.Error("invalid RQC in pull response",
					"height_k", k, "height_i", i, "from", msg.Sender, "error", err)
				return
			}
		}
		n.Lock.Lock()
		if n.pullPreferredPeers == nil {
			n.pullPreferredPeers = make(map[uint64]string)
		}
		n.pullPreferredPeers[i] = msg.Sender
		n.Lock.Unlock()
		block.RQC = msg.RQC
		block.BlockStatus = UnresolvedRQC
		n.Lock.Lock()
		if n.rqcDigests == nil {
			n.rqcDigests = make(map[uint64][]byte)
		}
		n.rqcDigests[dataSN] = append([]byte(nil), msg.DataHash...)
		n.Lock.Unlock()
		n.stats.SetBroadcastEndTimeIfAbsent(dataSN, time.Now().UnixNano())

		n.receiveBlock(k, block)
		n.Logger.Debug("received block via pull", "height_k", k, "height_i", i, "from", msg.Sender)
	}
}
