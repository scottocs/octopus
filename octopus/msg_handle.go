package octopus

import (
	"bytes"
	"errors"
	"time"

	"octopus/broadcast_primitive/aba"
	"octopus/broadcast_primitive/cbc"
	"octopus/common/base"
	"octopus/conn"
)

type abaStartRequest struct {
	instanceHeight uint64
	start          uint64
	end            uint64
	value          bool
	root           bool
}

// A certificate-only slot has no transaction array. A verified proposal
// with an empty array is a real block and can be delivered after decision 1.
func hasRQCPayload(block *Block) bool {
	if block == nil || block.Transactions == nil {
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
						// The transport allocates a fresh message per VAL. Its
						// authenticated byte slice remains read-only after dispatch.
						block, borrowed := proposalView(m.Data)
						if !borrowed {
							if err := decodeProposal(m.Data, &block); err != nil {
								n.Logger.Error("failed to decode block from VALMsg data", "error", err)
								return false
							}
						}
						proposerID, knownProposer := n.ClusterIndex[block.Proposer]
						if !knownProposer || block.Epoch != height ||
							uint64(n.NodeNum)*block.Epoch+block.ProposerID != m.DataSN ||
							block.Proposer != m.Proposer || proposerID != block.ProposerID {
							n.Logger.Error("VALMsg block identity does not match its CBC envelope",
								"DataSN", m.DataSN, "proposer", m.Proposer)
							return false
						}
						// A VAL alone never satisfies Ready. Even if this position became
						// dummy, a late correct proposer still needs its READY vote.
						canonical := m.Data
						if !borrowed {
							var err error
							canonical, err = canonicalProposalData(&block)
							if err != nil {
								return false
							}
						}
						cacheable := borrowed || bytes.Equal(canonical, m.Data)
						n.Lock.Lock()
						defer n.Lock.Unlock()
						if n.ledger.BlockStatus[block.Epoch][block.ProposerID] == ResolvedRQC {
							return false
						}
						if cacheable {
							n.rememberVALLocked(m.DataSN, &block, canonical)
						}
						return true
					}
					handle = func() {
						go func() {
							_ = cbcInst.HandleCBCValMsg(n.PrivateKey, &m)
							// A certificate recovered by slot may precede the original VAL.
							n.tryLateVAL(&m)
						}()
					}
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
		n.agreementRanges = make(map[aba.ABAInstanceID]time.Time)
	}
	if _, ok := n.agreementRanges[rangeID]; ok {
		n.abaLock.Unlock()
		return
	}
	entered := time.Now()
	n.agreementRanges[rangeID] = entered
	n.abaLock.Unlock()

	startedAt := entered.UnixNano()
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
	n.installCertificate(cert, false)
}

// installCertificate accepts only certificates already verified by CBC or PULL.
// A certificate enables agreement immediately, independently of the block.
func (n *Node) installCertificate(cert cbc.Certificate, pulled bool) {
	i, ok := n.ClusterIndex[cert.Proposer]
	sn := cert.DataSN
	if !ok || sn%uint64(n.NodeNum) != i || len(cert.DataHash) == 0 || len(cert.FinalSig) == 0 {
		return
	}
	k := sn / uint64(n.NodeNum)
	n.Lock.Lock()
	if len(n.rqcDigests[sn]) != 0 || (pulled && (n.resolvedBlocks[sn] != UnresolvedRQC || n.finishedLocked(sn, k, i))) {
		n.Lock.Unlock()
		return
	}
	n.rqcDigests[sn] = bytes.Clone(cert.DataHash)
	finished := n.finishedLocked(sn, k, i)
	n.countNewRQCLocked(k, !finished)
	waiters := n.certWaiters[sn]
	delete(n.certWaiters, sn)
	if finished {
		// A late certificate may still enable the preceding batch. Its
		// own finalized position must never be reopened.
		requests := n.lookaheadRequestsLocked(k)
		n.Lock.Unlock()
		n.notifyCertificateAdaptiveDelay(k, i)
		n.startABARequests(requests)
		return
	}
	if pulled {
		n.diagnostics.certificateRecoveries.Add(1)
	}
	n.cancelPullLocked(sn)
	if n.pendingBlocks[k] == nil {
		n.pendingBlocks[k] = make(map[uint64]*Block)
	}
	n.pendingBlocks[k][i] = &Block{Proposer: cert.Proposer, ProposerID: i, Epoch: k, RQC: bytes.Clone(cert.FinalSig), BlockStatus: UnresolvedRQC}
	// A recovered certificate can also complete the preceding batch's look-ahead.
	requests := n.collectABATriggerRequestsLocked(k)
	n.Lock.Unlock()

	n.stats.SetBroadcastEndTimeIfAbsent(sn, time.Now().UnixNano())
	for peer := range waiters {
		go n.sendPullResponse(&PullResponseMsg{Sender: n.Name, Epoch: k, ProposerID: i, DataHash: cert.DataHash, RQC: cert.FinalSig}, peer)
	}
	n.notifyCertificateAdaptiveDelay(k, i)
	n.startABARequests(requests)
	if pulled {
		if data := n.cachedPayload(sn, cert.Proposer, cert.DataHash); data != nil {
			n.installPayload(sn, data, cert.DataHash, false)
		}
	}
	if !cert.PayloadAvailable {
		n.startPullRecovery(k, i)
	}
}

func (n *Node) onCBCDelivered(decision cbc.Decision) {
	// Both CBC outputs are buffered. Either may be selected first.
	n.installCertificate(cbc.Certificate{DataSN: decision.DataSN, Proposer: decision.Proposer,
		DataHash: decision.DataHash, FinalSig: decision.FinalSig, PayloadAvailable: true}, false)
	n.installPayload(decision.DataSN, decision.Data, decision.DataHash, false)
}

func (n *Node) tryLateVAL(m *cbc.VALMsg) {
	n.Lock.RLock()
	waiting := n.resolvedBlocks[m.DataSN] == UnresolvedRQC
	hash := n.rqcDigests[m.DataSN]
	n.Lock.RUnlock()
	if waiting && len(hash) > 0 {
		n.installPayload(m.DataSN, m.Data, hash, false)
	}
}

// collectABATriggerRequestsLocked raises BatchReady for a fully certified batch
// or when the first column immediately following it reaches an RQC quorum.
func (n *Node) collectABATriggerRequestsLocked(blockEpoch uint64) []abaStartRequest {
	if n.abaRowThreshold <= 0 {
		return nil
	}

	batchColumns := uint64(n.abaRowThreshold)
	currentStart := (blockEpoch / batchColumns) * batchColumns
	currentEnd := currentStart + batchColumns - 1
	requests := n.lookaheadRequestsLocked(blockEpoch)

	// The final look-ahead column does not start another measured batch.
	if currentStart < n.roundNumber && n.isAllRQCReceivedInEpochRangeLocked(currentStart, currentEnd) {
		requests = append(requests, n.scheduleRootABAForEpochRangeLocked(currentStart, currentEnd, true)...)
	}
	return requests
}

func (n *Node) lookaheadRequestsLocked(blockEpoch uint64) []abaStartRequest {
	if n.abaRowThreshold <= 0 {
		return nil
	}
	batchColumns := uint64(n.abaRowThreshold)
	currentStart := (blockEpoch / batchColumns) * batchColumns
	if n.consumerView >= currentStart*uint64(n.NodeNum) {
		return nil
	}
	// Production uses just the first following column. The explicit benchmark
	// ablation can require a longer contiguous prefix, in any arrival order.
	if currentStart >= batchColumns && blockEpoch-currentStart < n.lookaheadColumns() &&
		n.lookaheadReadyLocked(currentStart) {
		previousStart := currentStart - batchColumns
		previousEnd := currentStart - 1
		value := n.rootOnlyBestCase || n.isAllRQCReceivedInEpochRangeLocked(previousStart, previousEnd)
		return n.scheduleRootABAForEpochRangeLocked(previousStart, previousEnd, value)
	}

	return nil
}

func (n *Node) lookaheadReadyLocked(start uint64) bool {
	for i := uint64(0); i < n.lookaheadColumns(); i++ {
		counts := n.rqcByColumn[start+i]
		if counts == nil || counts.seen < n.GetQuorumSize() {
			return false
		}
	}
	return true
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

// Call only after the first verified certificate for a slot, under n.Lock.
func (n *Node) countNewRQCLocked(epoch uint64, pending bool) {
	c := n.rqcByColumn[epoch]
	if c == nil {
		c = &columnRQCs{}
		n.rqcByColumn[epoch] = c
	}
	c.seen++
	if pending {
		c.pending++
	}
}

func (n *Node) countReceivedRQCLocked(epoch uint64) int {
	if c := n.rqcByColumn[epoch]; c != nil {
		return c.pending
	}
	return 0
}

// onABADecided handles all three levels of the row-oriented consumer:
// one root batch, one segment per proposer row, and recursive row refinement.
func (n *Node) onABADecided(decision aba.Decision) {
	n.abaLock.Lock()
	n.abaInstanceNum++
	kind := "aba_refinement"
	if n.isRootBatchRange(decision.Start, decision.End) {
		kind = "aba_root"
	} else if decision.End-decision.Start == uint64(n.abaRowThreshold-1)*uint64(n.NodeNum) {
		// With ell=1, each first-level row is itself a singleton.
		kind = "aba_row"
	}
	id := aba.ABAInstanceID{Start: decision.Start, End: decision.End}
	n.abaTimings = append(n.abaTimings, base.AgreementTiming{
		Kind: kind, Start: id.Start, End: id.End, Bit: decision.Value,
		Entered: n.agreementRanges[id], Proposed: decision.ProposedAt, Decided: decision.DecidedAt,
	})
	n.abaLock.Unlock()

	if !decision.Value {
		switch {
		case decision.Start == decision.End:
			// Only a singleton decision 0 produces a dummy block.
			n.markBlockAsDQC(decision.Start)
			n.Logger.Info("ABA decided false for block", "dataSN", decision.Start)
		case n.isRootBatchRange(decision.Start, decision.End):
			n.diagnostics.rootDecisionFalse.Add(1)
			if n.NodeNum > 0 && n.abaRowThreshold > 0 {
				n.getZeroDelay().observeRootDecidedFalse(
					decision.Start/uint64(n.NodeNum),
					uint64(n.abaRowThreshold),
					uint64(n.NodeNum),
					n.producerSpace,
					n.abaInputZeroDelay,
				)
			}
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

	if n.isRootBatchRange(decision.Start, decision.End) {
		n.diagnostics.rootDecisionTrue.Add(1)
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
	n.diagnostics.missingAfterTrue.Add(uint64(len(missing)))
	n.advanceViewLocked()
	n.Lock.Unlock()

	for _, ref := range missing {
		n.startPullRecovery(ref.epoch, ref.proposerID)
	}

	n.Logger.Info("ABA decided true for range",
		"start", decision.Start, "end", decision.End, "step", step)
}

func (n *Node) getZeroDelay() *adaptiveZeroDelay {
	n.abaLock.Lock()
	if n.zeroDelay == nil {
		n.zeroDelay = newAdaptiveZeroDelay()
	}
	z := n.zeroDelay
	n.abaLock.Unlock()
	return z
}

func (n *Node) notifyCertificateAdaptiveDelay(col, pid uint64) {
	if n.abaInputZeroDelay <= 0 || n.NodeNum <= 0 {
		return
	}
	z := n.getZeroDelay()
	z.observeProposerCert(col, pid)
	now := time.Now()
	nodeNum := uint64(n.NodeNum)

	// 1. Early wakeup for any pending tentative-0 range whose certificates are now ready.
	for _, req := range z.candidatesForColumn(col) {
		if !n.hasRQCsForABARequest(req) {
			continue
		}
		id := aba.ABAInstanceID{Start: req.start, End: req.end}
		if readyReq, ok := z.claimEarlyWakeup(id, nodeNum, n.abaInputZeroDelay, now); ok {
			readyReq.value = true
			n.submitABAInput(readyReq)
		}
	}

	// 2. Late-arrival tail measurement for root batches and row ranges.
	if width := uint64(n.abaRowThreshold); width > 0 {
		startCol := (col / width) * width
		n.Lock.RLock()
		allSeen := true
		for c := startCol; c < startCol+width; c++ {
			if counts := n.rqcByColumn[c]; counts == nil || counts.seen < n.NodeNum {
				allSeen = false
				break
			}
		}
		n.Lock.RUnlock()
		if allSeen {
			z.observeLateRootComplete(startCol, n.abaInputZeroDelay, now)
		}
	}
	z.observeLateRowsComplete(col, pid, func(startCol, endCol uint64) bool {
		n.Lock.RLock()
		defer n.Lock.RUnlock()
		for c := startCol; c <= endCol; c++ {
			if len(n.rqcDigests[c*nodeNum+pid]) == 0 {
				return false
			}
		}
		return true
	}, n.abaInputZeroDelay, now)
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
		if n.zeroDelay == nil {
			n.zeroDelay = newAdaptiveZeroDelay()
		}
		z := n.zeroDelay
		n.abaLock.Unlock()
		request := req
		if request.value || n.abaInputZeroDelay <= 0 {
			n.submitABAInput(request)
			continue
		}
		nodeNum := uint64(max(1, n.NodeNum))
		startCol, endCol := request.start/nodeNum, request.end/nodeNum
		pid := request.start % nodeNum
		delay := z.currentDelay(request.root, pid, startCol, n.producerSpace, uint64(n.abaRowThreshold), n.abaInputZeroDelay)
		z.registerPending(id, request, startCol, endCol, pid, delay, time.Now(), func() {
			if expired, ok := z.popExpired(id, nodeNum); ok {
				n.submitABAInput(expired)
			}
		})
		if delay <= 0 {
			n.submitABAInput(request)
		}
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
	if req.root && req.start%nodeNum == 0 && req.end%nodeNum == nodeNum-1 {
		return n.isAllRQCReceivedInEpochRangeLocked(req.start/nodeNum, req.end/nodeNum)
	}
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

	n.cancelPullLocked(dataSN)
	delete(n.certWaiters, dataSN)
	n.forgetVALLocked(dataSN)
	delete(n.payloads, dataSN)
	if hasRQCCertificate(n.pendingBlocks[epoch][proposerID]) {
		n.rqcByColumn[epoch].pending--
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
		if hasRQCCertificate(block) {
			n.rqcByColumn[epoch].pending--
		}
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

	// Retain decided values and proofs for late requesters throughout the run;
	// spill older committed payloads to TMPDIR to keep resident memory bounded.
	n.ledger.H = n.consumerView / nodeNum
	admitted := min(n.ledger.H+n.producerSpace, n.producerEnd())
	if admitted > n.producerBroadcastLimit {
		n.producerBroadcastLimit = admitted
	}
	n.schedulePayloadArchiveLocked()
	n.Logger.Debug("advanced consumer view", "from", oldView, "to", n.consumerView)
}
