package sdumbo

import (
	"fmt"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/sign"
)

// ============================================================================
// SMVBA Initialization and Setup
// ============================================================================

// startSMVBA initiates the SMVBA protocol for an epoch
// This is called after receiving n-f FINAL messages from the broadcast phase
func (n *Node) startSMVBA(epoch uint64) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	// Status should already be PB1 if set by handleFinalMsg
	// If not PB1, another goroutine got here first, so return
	if mvbaInst.status != MVBAStatusPB1 {
		n.mvbaLock.Unlock()
		return
	}

	// Collect n-f locks from FINAL messages to build Wi
	lockVector := make([]*FINALMsg, 0, len(mvbaInst.pb1LockReceived))
	for _, finalMsg := range mvbaInst.pb1LockReceived {
		lockVector = append(lockVector, finalMsg)
	}
	currentView := mvbaInst.view
	n.mvbaLock.Unlock()

	// Start SMVBA PB1: broadcast our value
	pb1Inst := n.getOrCreateSMVBAPB1(epoch, currentView)

	// Start listener for PB1 outputs (before broadcasting)
	go n.listenSMVBAPB1Outputs(epoch, pb1Inst)

	// Use Wi (vector of n-f locks) as input to SMVBA instead of own block
	data, err := utils.Encode(lockVector)
	if err != nil {
		n.logger.Error("failed to encode lock vector Wi for SMVBA", "epoch", epoch, "error", err)
		return
	}

	// Calculate unique data sequence number
	dataSN := epoch*uint64(n.nodeNum) + n.index

	lockVectorIndexs := make([]uint64, len(lockVector))
	for i, fm := range lockVector {
		lockVectorIndexs[i] = n.clusterIndex[fm.Proposer]
	}

	n.logger.Debug("start SMVBA with lock vector", "Wi", lockVectorIndexs, "epoch", epoch, "dataSN", dataSN, "lockCount", len(lockVector))

	if err := pb1Inst.BroadcastVALMsg(n.privateKey, dataSN, data, nil); err != nil {
		n.logger.Error("failed to broadcast in SMVBA PB1", "epoch", epoch, "error", err)
		return
	}
}

// ============================================================================
// SPB Phase 1 (PB1) - Broadcast Lock Vector Wi
// ============================================================================

// handleSMVBAPB1Val handles SMVBA PB1 VAL messages
func (n *Node) handleSMVBAPB1Val(m *pb.VALMsg) {
	// Extract epoch and view from pbname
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
	// Extract epoch and view from pbname
	epoch, view, err := extractEpochViewFromPBName(m.Pbname)
	if err != nil {
		n.logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb1Inst := n.getOrCreateSMVBAPB1(epoch, view)
	pb1Inst.HandlePBEchoMsg(m)
}

// listenSMVBAPB1Outputs listens for SMVBA PB1 outputs
func (n *Node) listenSMVBAPB1Outputs(epoch uint64, pb1Inst *pb.ProvableBroadcaster) {
	valueCh := pb1Inst.ReturnValueChan()
	lockCh := pb1Inst.ReturnLockChan()

	// Listen for PB1 lock outputs (proposer path: line 5 of Algorithm 2)
	go func() {
		for lock := range lockCh {
			n.onSMVBAPB1LockReceived(epoch, lock)
		}
	}()

	// Listen for PB1 value outputs (non-proposer path: line 8 of Algorithm 2)
	go func() {
		for value := range valueCh {
			n.onSMVBAPB1ValueReceived(epoch, value)
		}
	}()
}

// onSMVBAPB1LockReceived is called when SMVBA PB1 lock is received (Algorithm 2, line 5)
// This is the proposer path: after PB1 outputs lock, input to PB2
func (n *Node) onSMVBAPB1LockReceived(epoch uint64, lock pb.LockOutput) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	// Save the locked value from PB1 (h1, σ1)
	n.mvbaLock.Lock()
	if len(mvbaInst.lockedValue) == 0 {
		mvbaInst.lockedValue = lock.ValueHash
		mvbaInst.lockedSigma1 = lock.LockSig
	}
	alreadyStartedPB2 := mvbaInst.status >= MVBAStatusPB2
	currentView := mvbaInst.view
	n.mvbaLock.Unlock()

	// Start PB2 with (vs, σ1) as input (Algorithm 2, line 6)
	if !alreadyStartedPB2 {
		go n.startSMVBAPB2(epoch, currentView, lock.Proposer, lock.ValueHash, lock.LockSig)
	}
}

// onSMVBAPB1ValueReceived is called when SMVBA PB1 value is received (Algorithm 2, line 8)
// This is the non-proposer path: when PB1 outputs value, output Lock
func (n *Node) onSMVBAPB1ValueReceived(epoch uint64, value pb.ValueOutput) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	// Compute hash of the value
	valueHash := utils.HashBytes(value.Data)

	// Save the value from PB1
	n.mvbaLock.Lock()
	// Save the Wi data (value.Data contains the encoded lock vector)
	mvbaInst.pb1Values[value.Proposer] = value.Data

	if len(mvbaInst.lockedValue) == 0 {
		mvbaInst.lockedValue = valueHash
	}
	n.mvbaLock.Unlock()
}

// ============================================================================
// SPB Phase 2 (PB2) - Broadcast Value Hash with σ1
// ============================================================================

// startSMVBAPB2 starts the second phase of SPB (Algorithm 2, line 6)
func (n *Node) startSMVBAPB2(epoch uint64, view uint64, proposer string, valueHash []byte, sigma1 []byte) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	if mvbaInst.status >= MVBAStatusPB2 {
		n.mvbaLock.Unlock()
		return
	}
	mvbaInst.status = MVBAStatusPB2
	n.mvbaLock.Unlock()

	pb2Inst := n.getOrCreateSMVBAPB2(epoch, view)

	// Start listener for PB2 outputs (before broadcasting)
	go n.listenSMVBAPB2Outputs(epoch, pb2Inst, proposer)

	// Input (vs, σ1) to PB2 (Algorithm 2, line 6)
	// We use sigma1 as auxiliary data for validation
	dataSN := epoch*uint64(n.nodeNum) + n.index

	if err := pb2Inst.BroadcastVALMsg(n.privateKey, dataSN, valueHash, sigma1); err != nil {
		n.logger.Error("failed to broadcast in SMVBA PB2", "epoch", epoch, "error", err)
		return
	}
}

// handleSMVBAPB2Val handles SMVBA PB2 VAL messages
func (n *Node) handleSMVBAPB2Val(m *pb.VALMsg) {
	// Extract epoch and view from pbname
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
	// Extract epoch and view from pbname
	epoch, view, err := extractEpochViewFromPBName(m.Pbname)
	if err != nil {
		n.logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb2Inst := n.getOrCreateSMVBAPB2(epoch, view)
	pb2Inst.HandlePBEchoMsg(m)
}

// listenSMVBAPB2Outputs listens for SMVBA PB2 outputs
func (n *Node) listenSMVBAPB2Outputs(epoch uint64, pb2Inst *pb.ProvableBroadcaster, proposer string) {
	valueCh := pb2Inst.ReturnValueChan()
	lockCh := pb2Inst.ReturnLockChan()

	// Listen for PB2 lock outputs (Algorithm 2, line 6-7: output Finish)
	go func() {
		for lock := range lockCh {
			n.onSMVBAPB2LockReceived(epoch, lock)
		}
	}()

	// Listen for PB2 value outputs
	go func() {
		for value := range valueCh {
			// PB2 value outputs - just track for completeness
			_ = value
		}
	}()
}

// onSMVBAPB2LockReceived is called when SMVBA PB2 lock is received (Algorithm 2, line 7)
// Output Finish := (vs, σ2)
func (n *Node) onSMVBAPB2LockReceived(epoch uint64, lock pb.LockOutput) {
	// Send FINISH message with σ2 from PB2 (Algorithm 2, line 7)
	finishMsg := FINISHMsg{
		Proposer: lock.Proposer,
		ID:       epoch,
		View:     0,
		V:        lock.ValueHash,
		Sigma:    lock.LockSig, // This is σ2 from PB2
	}

	if err := n.broadcastFinishMsg(&finishMsg); err != nil {
		n.logger.Error("failed to broadcast FINISH", "epoch", epoch, "error", err)
	}
}

// handleFinishMsg handles incoming FINISH messages
func (n *Node) handleFinishMsg(m *FINISHMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	alreadyStartedSMVBALE := false

	n.mvbaLock.Lock()
	// Check if already started LE to avoid duplicate processing
	if mvbaInst.status == MVBAStatusDone || mvbaInst.leaderDecided {
		alreadyStartedSMVBALE = true
	}

	if mvbaInst.status == MVBAStatusPB1 {
		mvbaInst.status = MVBAStatusFinish
	}
	// Store the complete FINISH message
	mvbaInst.pb2ValueReceived[m.Proposer] = m
	receivedCount := len(mvbaInst.pb2ValueReceived)

	// When we receive n-f FINISH messages, start leader election (only once)
	if receivedCount >= n.quorumNum && !alreadyStartedSMVBALE {
		// Mark status as Done immediately to prevent duplicate starts
		mvbaInst.status = MVBAStatusDone
		finishMsgIndexs := make([]uint64, len(mvbaInst.pb2ValueReceived))
		i := 0
		for proposer := range mvbaInst.pb2ValueReceived {
			finishMsgIndexs[i] = n.clusterIndex[proposer]
			i++
		}
		n.logger.Debug("received n-f FINISH messages from"+fmt.Sprint(finishMsgIndexs)+", starting leader election", "epoch", m.ID)
		n.mvbaLock.Unlock()
		go n.startLeaderElection(m.ID)
		return
	}
	n.mvbaLock.Unlock()
}

// ============================================================================
// Leader Election Phase
// ============================================================================

// startLeaderElection starts the leader election for SMVBA
func (n *Node) startLeaderElection(epoch uint64) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	// Status should already be Done if set by handleFinishMsg or handleDoneMsg
	// If not Done or already decided, return
	if mvbaInst.status != MVBAStatusDone || mvbaInst.leaderDecided {
		n.mvbaLock.Unlock()
		return
	}
	currentView := mvbaInst.view
	n.mvbaLock.Unlock()

	leInst := n.getOrCreateSMVBALE(epoch, currentView)

	// Start listener before starting election
	go n.listenLeaderDecision(epoch, leInst)

	// Immediately send DONE message together with Election's SHARE message
	doneMsg := DONEMsg{
		Proposer: n.name,
		ID:       epoch,
		View:     currentView,
		Share:    nil, // Share is not needed here, it's in the LE SHARE message
	}

	if err := n.broadcastDoneMsg(&doneMsg); err != nil {
		n.logger.Error("failed to broadcast DONE", "epoch", epoch, "error", err)
	}

	n.logger.Debug("started leader election and sent DONE", "epoch", epoch)

	// Start election (this will broadcast SHARE message)
	if err := leInst.StartElection(n.privateKey, epoch); err != nil {
		n.logger.Error("failed to start leader election", "epoch", epoch, "error", err)
		return
	}
}

// listenLeaderDecision listens for leader election results
func (n *Node) listenLeaderDecision(epoch uint64, leInst *le.LeaderElection) {
	decideCh := leInst.ReturnDecisionChan()

	for decision := range decideCh {
		n.logger.Debug("leader elected", "epoch", epoch, "leader", decision.Leader)
		n.onLeaderElected(epoch, decision)
		return
	}
}

// handleLEShareMsg handles incoming LE SHARE messages
func (n *Node) handleLEShareMsg(m *le.SHAREMsg) {
	// Parse epoch and view from the LE instance name "sDumbo-r{epoch}-v{view}-smvba-le-{nodeName}"
	lename := m.Lename

	// Extract epoch and view from LE name
	epoch, view, err := extractEpochViewFromLEName(lename)
	if err != nil {
		n.logger.Error("failed to extract epoch and view from LE name", "lename", lename, "error", err)
		return
	}

	leInst := n.getOrCreateSMVBALE(epoch, view)
	if err := leInst.HandleShareMsg(m); err != nil {
		n.logger.Error("failed to handle LE SHARE", "epoch", epoch, "view", view, "sender", m.Sender, "error", err)
	}
}

// onLeaderElected is called when a leader is elected
func (n *Node) onLeaderElected(epoch uint64, decision le.LeaderDecision) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	mvbaInst.leaderDecided = true
	// Convert leader name to index
	leaderIdx := n.clusterIndex[decision.Leader]
	mvbaInst.electedLeader = leaderIdx
	n.mvbaLock.Unlock()

	// Upon Election returns �? immediately enter PreVote phase
	go n.enterVotingPhase(epoch)
}

// handleDoneMsg handles incoming DONE messages
func (n *Node) handleDoneMsg(m *DONEMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)

	n.mvbaLock.Lock()
	// If already decided or election started, ignore further DONE messages
	if mvbaInst.status >= MVBAStatusDone {
		n.mvbaLock.Unlock()
		return
	}

	mvbaInst.doneReceived[m.Proposer] = true
	receivedCount := len(mvbaInst.doneReceived)

	// When we receive f+1 DONE messages, start Election if not started yet
	f := n.nodeNum - n.quorumNum
	if receivedCount >= f+1 {
		// Mark status as Done immediately to prevent duplicate starts
		mvbaInst.status = MVBAStatusDone
		n.logger.Debug("received f+1 DONE messages, starting leader election", "epoch", m.ID, "received", receivedCount, "f", f)
		n.mvbaLock.Unlock()
		go n.startLeaderElection(m.ID)
		return
	}
	n.mvbaLock.Unlock()
}

// ============================================================================
// Voting Phase - PreVote, Vote, and Halt
// ============================================================================

// enterVotingPhase enters the voting phase of SMVBA
func (n *Node) enterVotingPhase(epoch uint64) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	if mvbaInst.status >= MVBAStatusPreVote {
		n.mvbaLock.Unlock()
		return
	}
	mvbaInst.status = MVBAStatusPreVote
	leader := mvbaInst.electedLeader

	// Check if we received a valid Finish from leader �?
	leaderName := n.clusterName[leader]
	finishMsg, hasFinishFromLeader := mvbaInst.pb2ValueReceived[leaderName]

	if hasFinishFromLeader {
		// Short-cut path (Algorithm 5, line 12-16):
		// When we have leader's Finish, directly use its σ_2 and send HALT
		leaderWiData := mvbaInst.pb1Values[leaderName]
		mvbaInst.status = MVBAStatusHalt
		mvbaInst.haltSent = true
		mvbaInst.halted = true
		mvbaInst.status = MVBAStatusDecided
		mvbaInst.decidedValue = finishMsg.V
		mvbaInst.decidedSigma2 = finishMsg.Sigma
		n.mvbaLock.Unlock()

		finishMsgIndexs := make([]uint64, len(mvbaInst.pb2ValueReceived))
		i := 0
		for proposer := range mvbaInst.pb2ValueReceived {
			finishMsgIndexs[i] = n.clusterIndex[proposer]
			i++
		}
		n.logger.Debug("short-cut: receive Finish from:"+fmt.Sprint(finishMsgIndexs)+", sending HALT",
			"epoch", epoch, "leader", leaderName)

		// Send HALT message with σ_2 from leader's Finish
		haltMsg := HALTMsg{
			Proposer: n.name,
			ID:       epoch,
			View:     0,
			Leader:   leader,
			V:        finishMsg.V,
			Sigma2:   finishMsg.Sigma, // Use σ_2 from Finish directly
		}

		if err := n.broadcastHaltMsg(&haltMsg); err != nil {
			n.logger.Error("failed to broadcast HALT in short-cut", "epoch", epoch, "error", err)
			return
		}

		// Commit blocks and trigger next epoch
		n.commitBlocksFromWi(epoch, leaderWiData)

		select {
		case n.nextEpoch <- epoch + 1:
		default:
		}
		return
	}

	// Normal path: enter PreVote phase
	hasLock := len(mvbaInst.lockedValue) > 0
	lockedValue := mvbaInst.lockedValue
	lockedSigma := mvbaInst.lockedSigma1
	n.mvbaLock.Unlock()

	// Send PreVote message
	if hasLock {
		// If SPB already returns Lock, vote Yes
		n.sendPreVoteYes(epoch, leader, lockedValue, lockedSigma)
	} else {
		// If no lock, vote No
		n.sendPreVoteNo(epoch, leader)
	}
}

// sendPreVoteYes sends a PreVote-Yes message
func (n *Node) sendPreVoteYes(epoch uint64, leader uint64, v []byte, sigma []byte) {
	n.logger.Debug("sending PreVote-Yes with lock", "epoch", epoch, "leader", leader)
	prevoteMsg := PREVOTEMsg{
		Proposer: n.name,
		ID:       epoch,
		View:     0,
		Leader:   leader,
		Yes:      true,
		V:        v,
		Sigma:    sigma,
		NoShare:  nil,
	}
	if err := n.broadcastPreVoteMsg(&prevoteMsg); err != nil {
		n.logger.Error("failed to broadcast PreVote-Yes", "epoch", epoch, "error", err)
	}
}

// sendPreVoteNo sends a PreVote-No message with threshold signature share
func (n *Node) sendPreVoteNo(epoch uint64, leader uint64) {
	n.logger.Debug("sending PreVote-No (no lock)", "epoch", epoch, "leader", leader)

	// Generate NoShare: a threshold signature share on "PreVote-No"
	noDigestData := struct {
		MsgType string
		Epoch   uint64
		View    uint64
		Leader  uint64
	}{
		MsgType: "PreVote-No",
		Epoch:   epoch,
		View:    0,
		Leader:  leader,
	}
	noDigestBytes, err := utils.Encode(noDigestData)
	if err != nil {
		n.logger.Error("failed to encode digest for PreVote-No share", "epoch", epoch, "error", err)
		return
	}

	// Sign with our threshold signature private key share
	noShare := sign.SignTSPartial(n.tsPrivateKey, noDigestBytes)

	prevoteMsg := PREVOTEMsg{
		Proposer: n.name,
		ID:       epoch,
		View:     0,
		Leader:   leader,
		Yes:      false,
		V:        nil,
		Sigma:    nil,
		NoShare:  noShare,
	}
	if err := n.broadcastPreVoteMsg(&prevoteMsg); err != nil {
		n.logger.Error("failed to broadcast PreVote-No", "epoch", epoch, "error", err)
	}
}

// handlePreVoteMsg handles PREVOTE messages
func (n *Node) handlePreVoteMsg(m *PREVOTEMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)

	n.mvbaLock.Lock()
	if _, exists := mvbaInst.prevoteReceived[m.Proposer]; exists {
		n.mvbaLock.Unlock()
		return
	}

	mvbaInst.prevoteReceived[m.Proposer] = m
	if m.Yes {
		mvbaInst.prevoteYesCount++
		// Save the locked value if we receive a Yes vote
		if len(m.V) > 0 && len(mvbaInst.lockedValue) == 0 {
			mvbaInst.lockedValue = m.V
			mvbaInst.lockedSigma1 = m.Sigma
		}
	} else {
		mvbaInst.prevoteNoCount++
	}

	yesCount := mvbaInst.prevoteYesCount
	noCount := mvbaInst.prevoteNoCount
	threshold := n.quorumNum
	alreadyVoted := mvbaInst.status >= MVBAStatusVote
	n.mvbaLock.Unlock()

	// If we have 2f+1 PreVote-Yes, send Vote-Yes (only once)
	if yesCount >= threshold && !alreadyVoted {
		n.logger.Debug("received 2f+1 PreVote-Yes", "epoch", m.ID)
		go n.sendVoteYes(m.ID, m.Leader, m.V, m.Sigma)
	} else if noCount >= threshold && !alreadyVoted {
		// If we have 2f+1 PreVote-No, send Vote-No (only once)
		n.logger.Debug("received 2f+1 PreVote-No", "epoch", m.ID)
		go n.sendVoteNo(m.ID, m.Leader, m.NoShare)
	}
}

// sendVoteYes sends a Vote-Yes message with threshold signature share for stage 2
func (n *Node) sendVoteYes(epoch uint64, leader uint64, v []byte, sigma1 []byte) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	if mvbaInst.status >= MVBAStatusVote {
		n.mvbaLock.Unlock()
		return
	}
	mvbaInst.status = MVBAStatusVote
	n.mvbaLock.Unlock()

	n.logger.Debug("sending Vote-Yes", "epoch", epoch, "leader", leader)

	// Generate Stage2Share: a threshold signature share on (epoch, view, leader, stage=2, H(v))
	digestData := struct {
		Epoch  uint64
		View   uint64
		Leader uint64
		Stage  uint64
		VHash  []byte
	}{
		Epoch:  epoch,
		View:   0,
		Leader: leader,
		Stage:  2,
		VHash:  v,
	}
	digestBytes, err := utils.Encode(digestData)
	if err != nil {
		n.logger.Error("failed to encode digest for Stage2Share", "epoch", epoch, "error", err)
		return
	}

	// Sign with our threshold signature private key share
	stage2Share := sign.SignTSPartial(n.tsPrivateKey, digestBytes)

	voteMsg := VOTEMsg{
		Proposer:      n.name,
		ID:            epoch,
		View:          0,
		Leader:        leader,
		Yes:           true,
		V:             v,
		Sigma1:        sigma1,
		Stage2Share:   stage2Share,
		SigmaPN:       nil,
		UnlockedShare: nil,
	}

	if err := n.broadcastVoteMsg(&voteMsg); err != nil {
		n.logger.Error("failed to broadcast Vote-Yes", "epoch", epoch, "error", err)
	}
}

// sendVoteNo sends a Vote-No message with aggregated σ_PN and unlocked share
func (n *Node) sendVoteNo(epoch uint64, leader uint64, noShare []byte) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	if mvbaInst.status >= MVBAStatusVote {
		n.mvbaLock.Unlock()
		return
	}
	mvbaInst.status = MVBAStatusVote

	// Collect PreVote-No shares to aggregate σ_PN
	var preVoteNoShares [][]byte
	for _, prevote := range mvbaInst.prevoteReceived {
		if !prevote.Yes && len(prevote.NoShare) > 0 {
			preVoteNoShares = append(preVoteNoShares, prevote.NoShare)
		}
	}
	n.mvbaLock.Unlock()

	n.logger.Debug("sending Vote-No", "epoch", epoch, "leader", leader, "noShareCount", len(preVoteNoShares))

	// Aggregate σ_PN from 2f+1 PreVote-No shares
	var sigmaPN []byte
	if len(preVoteNoShares) >= n.quorumNum {
		noDigestData := struct {
			MsgType string
			Epoch   uint64
			View    uint64
			Leader  uint64
		}{
			MsgType: "PreVote-No",
			Epoch:   epoch,
			View:    0,
			Leader:  leader,
		}
		noDigestBytes, err := utils.Encode(noDigestData)
		if err != nil {
			n.logger.Error("failed to encode digest for σ_PN aggregation", "epoch", epoch, "error", err)
			return
		}

		// Recover the complete threshold signature from 2f+1 PreVote-No shares
		sigmaPN = sign.AssembleIntactTSPartial(preVoteNoShares, n.tsPublicKey, noDigestBytes, n.quorumNum, n.nodeNum)
		n.logger.Debug("successfully aggregated σ_PN from PreVote-No shares", "epoch", epoch)
	} else {
		n.logger.Warn("insufficient PreVote-No shares for σ_PN aggregation", "epoch", epoch, "have", len(preVoteNoShares), "need", n.quorumNum)
		sigmaPN = []byte{}
	}

	// Generate UnlockedShare: a threshold signature share on "Unlocked" message
	unlockedDigestData := struct {
		MsgType string
		Epoch   uint64
		View    uint64
		Leader  uint64
	}{
		MsgType: "Unlocked",
		Epoch:   epoch,
		View:    0,
		Leader:  leader,
	}
	unlockedDigestBytes, err := utils.Encode(unlockedDigestData)
	if err != nil {
		n.logger.Error("failed to encode digest for Unlocked share", "epoch", epoch, "error", err)
		return
	}

	// Sign with our threshold signature private key share
	unlockedShare := sign.SignTSPartial(n.tsPrivateKey, unlockedDigestBytes)

	voteMsg := VOTEMsg{
		Proposer:      n.name,
		ID:            epoch,
		View:          0,
		Leader:        leader,
		Yes:           false,
		V:             nil,
		Sigma1:        nil,
		Stage2Share:   nil,
		SigmaPN:       sigmaPN,
		UnlockedShare: unlockedShare,
	}

	if err := n.broadcastVoteMsg(&voteMsg); err != nil {
		n.logger.Error("failed to broadcast Vote-No", "epoch", epoch, "error", err)
	}
}

// handleVoteMsg handles VOTE messages
func (n *Node) handleVoteMsg(m *VOTEMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)

	n.mvbaLock.Lock()
	if _, exists := mvbaInst.voteReceived[m.Proposer]; exists {
		n.mvbaLock.Unlock()
		return
	}

	mvbaInst.voteReceived[m.Proposer] = m
	if m.Yes {
		mvbaInst.voteYesCount++
		// Store Stage2Share for aggregating σ_2
		if len(m.Stage2Share) > 0 {
			mvbaInst.stage2Shares[m.Proposer] = m.Stage2Share
		}
		// Save the value from Vote-Yes
		if len(m.V) > 0 && len(mvbaInst.decidedValue) == 0 {
			mvbaInst.decidedValue = m.V
			mvbaInst.decidedSigma2 = m.Sigma1
		}
	} else {
		mvbaInst.voteNoCount++
	}

	yesCount := mvbaInst.voteYesCount
	noCount := mvbaInst.voteNoCount
	threshold := n.quorumNum
	alreadyHalted := mvbaInst.status >= MVBAStatusHalt

	// Collect stage2 shares and value for aggregation
	var stage2ShareList [][]byte
	var decidedValue []byte
	if yesCount >= threshold {
		for _, share := range mvbaInst.stage2Shares {
			stage2ShareList = append(stage2ShareList, share)
		}
		decidedValue = mvbaInst.decidedValue
	}
	n.mvbaLock.Unlock()

	// If we have 2f+1 Vote-Yes, aggregate σ_2 from Stage2Shares and send HALT
	if yesCount >= threshold && !alreadyHalted {
		n.logger.Debug("received 2f+1 Vote-Yes, aggregating σ_2", "epoch", m.ID, "shareCount", len(stage2ShareList))
		go n.sendHaltWithAggregation(m.ID, m.Leader, decidedValue, stage2ShareList)
	} else if noCount >= threshold && !alreadyHalted {
		// If we have 2f+1 Vote-No, move to next view (Algorithm lines 28-31)
		n.logger.Debug("received 2f+1 Vote-No, initiating view change", "epoch", m.ID, "currentView", m.View)
		go n.handleViewChange(m.ID, m.View, m.Leader)
	}
}

// sendHaltWithAggregation aggregates σ_2 from threshold signature shares and sends HALT
func (n *Node) sendHaltWithAggregation(epoch uint64, leader uint64, v []byte, stage2Shares [][]byte) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	if mvbaInst.status >= MVBAStatusHalt {
		n.mvbaLock.Unlock()
		return
	}
	mvbaInst.status = MVBAStatusHalt
	mvbaInst.haltSent = true

	// Get leader's Wi data
	leaderName := n.clusterName[leader]
	leaderWiData := mvbaInst.pb1Values[leaderName]
	n.mvbaLock.Unlock()

	//n.logger.Debug("aggregating σ_2 and sending HALT", "epoch", epoch, "leader", leader, "shareCount", len(stage2Shares))

	// Aggregate σ_2 from 2f+1 Stage2Shares
	var sigma2 []byte
	if len(stage2Shares) > 0 {
		// Construct the message to be signed: (epoch, view, leader, 2, H(v))
		digestData := struct {
			Epoch  uint64
			View   uint64
			Leader uint64
			Stage  uint64
			VHash  []byte
		}{
			Epoch:  epoch,
			View:   0,
			Leader: leader,
			Stage:  2,
			VHash:  v,
		}
		digestBytes, err := utils.Encode(digestData)
		if err != nil {
			n.logger.Error("failed to encode digest for σ_2 aggregation", "epoch", epoch, "error", err)
			return
		}

		// Recover the complete threshold signature from 2f+1 shares
		sigma2 = sign.AssembleIntactTSPartial(stage2Shares, n.tsPublicKey, digestBytes, n.quorumNum, n.nodeNum)
		//n.logger.Debug("successfully aggregated σ_2 from threshold signature shares", "epoch", epoch)
	} else {
		n.logger.Error("no Stage2Shares to aggregate", "epoch", epoch)
		return
	}

	n.logger.Debug("aggregated σ_2, sending HALT and decide", "epoch", epoch)

	haltMsg := HALTMsg{
		Proposer: n.name,
		ID:       epoch,
		View:     0,
		Leader:   leader,
		V:        v,
		Sigma2:   sigma2,
	}

	if err := n.broadcastHaltMsg(&haltMsg); err != nil {
		n.logger.Error("failed to broadcast HALT", "epoch", epoch, "error", err)
		return
	}

	// After sending HALT, immediately decide (short-cut optimization)
	n.mvbaLock.Lock()
	mvbaInst.halted = true
	mvbaInst.status = MVBAStatusDecided
	mvbaInst.decidedValue = v
	mvbaInst.decidedSigma2 = sigma2
	n.mvbaLock.Unlock()

	// Commit blocks
	n.commitBlocksFromWi(epoch, leaderWiData)

	// Trigger next epoch
	select {
	case n.nextEpoch <- epoch + 1:
	default:
	}
}

// handleViewChange handles view change when receiving 2f+1 Vote-No messages
// Implements Algorithm lines 28-31: compute σ_VN, update π, increment view
func (n *Node) handleViewChange(epoch uint64, currentView uint64, leader uint64) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	if mvbaInst.status >= MVBAStatusHalt {
		n.mvbaLock.Unlock()
		return
	}

	// Collect Vote-No messages to aggregate σ_VN (Algorithm line 29)
	var voteNoShares [][]byte
	for _, vote := range mvbaInst.voteReceived {
		if !vote.Yes && len(vote.UnlockedShare) > 0 {
			voteNoShares = append(voteNoShares, vote.UnlockedShare)
		}
	}

	// Get current input value for next view (v_i)
	currentInput := mvbaInst.currentViewInput
	n.mvbaLock.Unlock()

	// Aggregate σ_VN from 2f+1 Vote-No unlocked shares
	var sigmaVN []byte
	if len(voteNoShares) >= n.quorumNum {
		unlockedDigestData := struct {
			MsgType string
			Epoch   uint64
			View    uint64
			Leader  uint64
		}{
			MsgType: "Unlocked",
			Epoch:   epoch,
			View:    currentView,
			Leader:  leader,
		}
		unlockedDigestBytes, err := utils.Encode(unlockedDigestData)
		if err != nil {
			n.logger.Error("failed to encode digest for σ_VN aggregation", "epoch", epoch, "error", err)
			return
		}

		sigmaVN = sign.AssembleIntactTSPartial(voteNoShares, n.tsPublicKey, unlockedDigestBytes, n.quorumNum, n.nodeNum)
		n.logger.Debug("aggregated σ_VN from Vote-No shares", "epoch", epoch, "view", currentView)
	} else {
		n.logger.Warn("insufficient Vote-No shares for σ_VN aggregation", "epoch", epoch, "have", len(voteNoShares), "need", n.quorumNum)
		return
	}

	n.mvbaLock.Lock()
	// Increment view (Algorithm line 31: R �?R + 1)
	mvbaInst.view++
	newView := mvbaInst.view

	// Store (No, R, σ_VN) in π for next view (Algorithm line 30)
	// The currentViewInput will be used as input for the next view's SPB
	// Here we keep v_i unchanged since we didn't decide (Algorithm line 31: v_i �?v_i)

	n.logger.Debug("view change: entering new view",
		"epoch", epoch,
		"oldView", currentView,
		"newView", newView,
		"sigmaVN", len(sigmaVN) > 0)

	// Reset view-specific state for new view
	n.resetViewState(mvbaInst)
	n.mvbaLock.Unlock()

	// Start new view with SPB using current input value
	// The new view will use the same input (v_i) but with fresh PB instances
	go n.startNewView(epoch, newView, currentInput)
}

// startNewView starts a new view after view change
func (n *Node) startNewView(epoch uint64, view uint64, inputValue []byte) {
	n.logger.Debug("starting new view with SPB", "epoch", epoch, "view", view)

	// Start SPB (PB1) for the new view with the input value
	pb1Inst := n.getOrCreateSMVBAPB1(epoch, view)
	go n.listenSMVBAPB1Outputs(epoch, pb1Inst)

	// Use the input value (which should be Wi from previous attempt)
	dataSN := epoch*uint64(n.nodeNum) + n.index + view*1000 // Add view offset to ensure unique dataSN

	if err := pb1Inst.BroadcastVALMsg(n.privateKey, dataSN, inputValue, nil); err != nil {
		n.logger.Error("failed to broadcast in new view PB1", "epoch", epoch, "view", view, "error", err)
		return
	}

	// Note: After PB1/PB2 complete and we receive n-f FINISH messages,
	// handleFinishMsg will trigger startLeaderElection for this new view
	// Each view needs its own leader election (Algorithm line 9: �?�?Election[(id, R)])
}

// handleHaltMsg handles HALT messages with threshold signature verification
func (n *Node) handleHaltMsg(m *HALTMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)

	n.mvbaLock.Lock()
	if mvbaInst.halted {
		n.mvbaLock.Unlock()
		return
	}

	if _, exists := mvbaInst.haltReceived[m.Proposer]; exists {
		n.mvbaLock.Unlock()
		return
	}

	// Verify: k = Election[(id, R)]
	if mvbaInst.leaderDecided && m.Leader != mvbaInst.electedLeader {
		n.logger.Warn("received HALT for wrong leader", "epoch", m.ID, "haltLeader", m.Leader, "electedLeader", mvbaInst.electedLeader)
		n.mvbaLock.Unlock()
		return
	}

	// Verify threshold signature σ_2
	if m.Sigma2 == nil || len(m.Sigma2) == 0 {
		n.logger.Warn("received HALT message without σ_2", "epoch", m.ID, "proposer", m.Proposer)
		n.mvbaLock.Unlock()
		return
	}

	// σ_2 is a PB2 Lock signature, verify using PB's Echo digest structure
	// PB Lock signature signs: (Tag="LOCK", Proposer=leader, DataSN=epoch*nodeNum+leaderIndex, ValueHash=m.V)
	leaderName := n.clusterName[m.Leader]
	leaderDataSN := m.ID*uint64(n.nodeNum) + m.Leader

	echoDigest := pb.EchoDigest{
		Tag:       "LOCK",
		Proposer:  leaderName,
		DataSN:    leaderDataSN,
		ValueHash: m.V,
	}
	digestBytes, err := utils.Encode(echoDigest)
	if err != nil {
		n.logger.Error("failed to encode PB Echo digest for σ_2 verification", "epoch", m.ID, "error", err)
		n.mvbaLock.Unlock()
		return
	}

	// Verify the threshold signature against PB's digest structure
	ok, verifyErr := sign.VerifyTS(n.tsPublicKey, digestBytes, m.Sigma2)
	if verifyErr != nil || !ok {
		n.logger.Warn("invalid PB Lock signature σ_2 in HALT message",
			"epoch", m.ID,
			"proposer", m.Proposer,
			"leader", m.Leader,
			"leaderName", leaderName,
			"ok", ok,
			"error", verifyErr)
		n.mvbaLock.Unlock()
		return
	}

	mvbaInst.haltReceived[m.Proposer] = m
	haltCount := len(mvbaInst.haltReceived)
	haltSent := mvbaInst.haltSent

	// Upon receiving 2f+1 HALT messages: amplify and decide
	if haltCount >= n.quorumNum && !mvbaInst.halted {
		mvbaInst.halted = true
		mvbaInst.status = MVBAStatusDecided
		mvbaInst.decidedValue = m.V
		mvbaInst.decidedSigma2 = m.Sigma2

		// Get the leader's Wi data from PB1 values
		leaderName := n.clusterName[m.Leader]
		leaderWiData := mvbaInst.pb1Values[leaderName]
		n.mvbaLock.Unlock()

		n.logger.Debug("received 2f+1 HALT messages, amplifying and deciding", "epoch", m.ID)

		// Amplify: multicast HALT message (only if not sent before)
		if !haltSent {
			amplifyMsg := HALTMsg{
				Proposer: n.name,
				ID:       m.ID,
				View:     m.View,
				Leader:   m.Leader,
				V:        m.V,
				Sigma2:   m.Sigma2,
			}
			if err := n.broadcastHaltMsg(&amplifyMsg); err != nil {
				n.logger.Error("failed to amplify HALT", "epoch", m.ID, "error", err)
			}
		}

		// Decode Wi and commit only blocks in leader's lock vector
		n.commitBlocksFromWi(m.ID, leaderWiData)

		// Trigger next epoch since this epoch is decided
		select {
		case n.nextEpoch <- m.ID + 1:
		default:
		}
	} else {
		n.mvbaLock.Unlock()
	}
}

// ============================================================================
// Helper Functions
// ============================================================================

// commitBlocksFromWi decodes Wi data and commits only blocks in the lock vector
func (n *Node) commitBlocksFromWi(epoch uint64, wiData []byte) {
	if len(wiData) == 0 {
		n.logger.Warn("no Wi data to decode, cannot commit blocks", "epoch", epoch)
		return
	}

	// Decode Wi (lock vector)
	var lockVector []*FINALMsg
	if err := utils.Decode(wiData, &lockVector); err != nil {
		n.logger.Error("failed to decode Wi data", "epoch", epoch, "error", err)
		return
	}

	lockVectorIndexs := make([]uint64, len(lockVector))
	for i, fm := range lockVector {
		lockVectorIndexs[i] = n.clusterIndex[fm.Proposer]
	}

	// Extract proposer names from lock vector
	proposersInWi := make(map[string]bool)
	for _, finalMsg := range lockVector {
		proposersInWi[finalMsg.Proposer] = true
	}

	// Commit blocks from proposers in Wi
	n.lock.RLock()
	blocks := make([]*Block, 0)
	if epochBlocks, exists := n.ledger.blocks[epoch]; exists {
		for _, block := range epochBlocks {
			// Only commit blocks whose proposers are in Wi
			if proposersInWi[block.Proposer] {
				blocks = append(blocks, block)
			}
		}
	}
	n.lock.RUnlock()

	// Commit the filtered blocks
	for _, block := range blocks {
		n.commitBlock(epoch, block)
	}

	n.logger.Debug("committed blocks from Wi", "epoch", epoch, "lockVector", lockVectorIndexs)
}
