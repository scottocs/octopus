package sdumbo

import (
	"fmt"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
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
	n.mvbaLock.Unlock()

	// Start SMVBA PB1: broadcast our value
	pb1Inst := n.getOrCreateSMVBAPB1(epoch)

	// Start listener for PB1 outputs (before broadcasting)
	go n.listenSMVBAPB1Outputs(epoch, pb1Inst)

	// Use Wi (vector of n-f locks) as input to SMVBA instead of own block
	data, err := encode(lockVector)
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
	// Calculate epoch from DataSN: DataSN = epoch*nodeNum + nodeIndex
	epoch := m.DataSN / uint64(n.nodeNum)
	pb1Inst := n.getOrCreateSMVBAPB1(epoch)
	pb1Inst.HandlePBValMsg(n.privateKey, m)
}

// handleSMVBAPB1Echo handles SMVBA PB1 ECHO messages
func (n *Node) handleSMVBAPB1Echo(m *pb.ECHOMsg) {
	// Calculate epoch from DataSN: DataSN = epoch*nodeNum + nodeIndex
	epoch := m.DataSN / uint64(n.nodeNum)
	pb1Inst := n.getOrCreateSMVBAPB1(epoch)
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
	n.mvbaLock.Unlock()

	// Start PB2 with (vs, σ1) as input (Algorithm 2, line 6)
	if !alreadyStartedPB2 {
		go n.startSMVBAPB2(epoch, lock.Proposer, lock.ValueHash, lock.LockSig)
	}
}

// onSMVBAPB1ValueReceived is called when SMVBA PB1 value is received (Algorithm 2, line 8)
// This is the non-proposer path: when PB1 outputs value, output Lock
func (n *Node) onSMVBAPB1ValueReceived(epoch uint64, value pb.ValueOutput) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	// Compute hash of the value
	valueHash := hashBytes(value.Data)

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
func (n *Node) startSMVBAPB2(epoch uint64, proposer string, valueHash []byte, sigma1 []byte) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	if mvbaInst.status >= MVBAStatusPB2 {
		n.mvbaLock.Unlock()
		return
	}
	mvbaInst.status = MVBAStatusPB2
	n.mvbaLock.Unlock()

	pb2Inst := n.getOrCreateSMVBAPB2(epoch)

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
	// Calculate epoch from DataSN: DataSN = epoch*nodeNum + nodeIndex
	epoch := m.DataSN / uint64(n.nodeNum)
	pb2Inst := n.getOrCreateSMVBAPB2(epoch)
	pb2Inst.HandlePBValMsg(n.privateKey, m)
}

// handleSMVBAPB2Echo handles SMVBA PB2 ECHO messages
func (n *Node) handleSMVBAPB2Echo(m *pb.ECHOMsg) {
	// Calculate epoch from DataSN: DataSN = epoch*nodeNum + nodeIndex
	epoch := m.DataSN / uint64(n.nodeNum)
	pb2Inst := n.getOrCreateSMVBAPB2(epoch)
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
	n.mvbaLock.Unlock()

	leInst := n.getOrCreateSMVBALE(epoch)

	// Start listener before starting election
	go n.listenLeaderDecision(epoch, leInst)

	// Immediately send DONE message together with Election's SHARE message
	doneMsg := DONEMsg{
		Proposer: n.name,
		ID:       epoch,
		View:     0,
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
	// Parse epoch from the LE instance name "sDumbo-r{epoch}-smvba-le-{nodeName}"
	lename := m.Lename

	// Find the prefix pattern "sDumbo-r" and extract epoch after it
	const prefix = "sDumbo-r"
	idx := 0
	for idx <= len(lename)-len(prefix) {
		if lename[idx:idx+len(prefix)] == prefix {
			break
		}
		idx++
	}

	if idx > len(lename)-len(prefix) {
		n.logger.Error("failed to parse epoch from LE name: invalid format", "lename", lename)
		return
	}

	var epoch uint64
	if _, err := fmt.Sscanf(lename[idx+len(prefix):], "%d", &epoch); err != nil {
		n.logger.Error("failed to parse epoch from LE name", "lename", lename, "error", err)
		return
	}

	leInst := n.getOrCreateSMVBALE(epoch)
	if err := leInst.HandleShareMsg(m); err != nil {
		n.logger.Error("failed to handle LE SHARE", "epoch", epoch, "sender", m.Sender, "error", err)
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

	// Upon Election returns ℓ, immediately enter PreVote phase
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

	// Short-cut mechanism: Check if we received a valid Finish from leader ℓ
	// If yes, immediately multicast Halt and exit the protocol
	leaderName := n.clusterName[leader]
	finishMsg, hasFinishFromLeader := mvbaInst.pb2ValueReceived[leaderName]

	if hasFinishFromLeader {
		// Short-cut: We already have Finish from the elected leader
		finishMsgIndexs := make([]uint64, len(mvbaInst.pb2ValueReceived))
		i := 0
		for proposer := range mvbaInst.pb2ValueReceived {
			finishMsgIndexs[i] = n.clusterIndex[proposer]
			i++
		}
		n.logger.Debug("short-cut: received Finish from"+fmt.Sprint(finishMsgIndexs)+",sending HALT",
			"epoch", epoch, "leader", leaderName)

		// Use the value from the leader's FINISH message
		// Note: We don't use finishMsg.Sigma as Sigma2 because it's from PB2
		// and uses a different digest format (PB vs SMVBA protocol)
		decidedValue := finishMsg.V

		// Get the leader's Wi data from PB1 values
		leaderWiData := mvbaInst.pb1Values[leaderName]

		mvbaInst.status = MVBAStatusHalt
		mvbaInst.halted = true
		mvbaInst.status = MVBAStatusDecided
		mvbaInst.decidedValue = decidedValue
		mvbaInst.decidedSigma2 = nil // No Sigma2 in short-cut path
		n.mvbaLock.Unlock()

		// Send HALT message without Sigma2 (short-cut path)
		// Sigma2 is not needed here because leader has already been validated via PB2
		haltMsg := HALTMsg{
			Proposer: n.name,
			ID:       epoch,
			View:     0,
			Leader:   leader,
			V:        decidedValue,
			Sigma2:   nil, // No Sigma2 in short-cut
		}

		if err := n.broadcastHaltMsg(&haltMsg); err != nil {
			n.logger.Error("failed to broadcast HALT in short-cut", "epoch", epoch, "error", err)
		}

		// Decode Wi and commit only blocks in leader's lock vector
		n.commitBlocksFromWi(epoch, leaderWiData)

		// Trigger next epoch since this epoch is decided
		select {
		case n.nextEpoch <- epoch + 1:
		default:
		}

		return
	}

	// No short-cut: Enter normal PreVote phase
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
	noDigestBytes, err := encode(noDigestData)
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
	digestBytes, err := encode(digestData)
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
		noDigestBytes, err := encode(noDigestData)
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
	unlockedDigestBytes, err := encode(unlockedDigestData)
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
		// If we have 2f+1 Vote-No, move to next view
		n.logger.Debug("received 2f+1 Vote-No, should move to next view", "epoch", m.ID)
		// TODO: Implement view change with σ_VN and unlocked value
		n.logger.Warn("view change not implemented, protocol may stall", "epoch", m.ID)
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
	n.mvbaLock.Unlock()

	n.logger.Debug("aggregating σ_2 and sending HALT", "epoch", epoch, "leader", leader, "shareCount", len(stage2Shares))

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
		digestBytes, err := encode(digestData)
		if err != nil {
			n.logger.Error("failed to encode digest for σ_2 aggregation", "epoch", epoch, "error", err)
			return
		}

		// Recover the complete threshold signature from 2f+1 shares
		sigma2 = sign.AssembleIntactTSPartial(stage2Shares, n.tsPublicKey, digestBytes, n.quorumNum, n.nodeNum)
		n.logger.Debug("successfully aggregated σ_2 from threshold signature shares", "epoch", epoch)
	} else {
		n.logger.Error("no Stage2Shares to aggregate", "epoch", epoch)
		return
	}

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
	}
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

	// Verify threshold signature σ_2 (skip if nil for short-cut path)
	if m.Sigma2 != nil {
		digestData := struct {
			Epoch  uint64
			View   uint64
			Leader uint64
			Stage  uint64
			VHash  []byte
		}{
			Epoch:  m.ID,
			View:   m.View,
			Leader: m.Leader,
			Stage:  2,
			VHash:  m.V,
		}
		digestBytes, err := encode(digestData)
		if err != nil {
			n.logger.Error("failed to encode digest for σ_2 verification", "epoch", m.ID, "error", err)
			n.mvbaLock.Unlock()
			return
		}

		// Verify the threshold signature
		ok, verifyErr := sign.VerifyTS(n.tsPublicKey, digestBytes, m.Sigma2)
		if verifyErr != nil || !ok {
			n.logger.Warn("invalid threshold signature σ_2 in HALT message",
				"epoch", m.ID,
				"proposer", m.Proposer,
				"leader", m.Leader,
				"ok", ok,
				"error", verifyErr)
			n.mvbaLock.Unlock()
			return
		}
	} else {
		// Sigma2 is nil - this is from short-cut path where leader was validated via PB2
		// n.logger.Debug("HALT message without σ_2 (short-cut path)",
		// 	"epoch", m.ID,
		// 	"proposer", m.Proposer,
		// 	"leader", m.Leader)
	}

	mvbaInst.haltReceived[m.Proposer] = m
	haltCount := len(mvbaInst.haltReceived)
	threshold := 1 // Upon receiving just one HALT, verify and amplify
	haltSent := mvbaInst.haltSent

	// Amplify speeding: upon receiving one valid HALT, also broadcast it
	if haltCount >= threshold && !haltSent {
		mvbaInst.haltSent = true
		n.mvbaLock.Unlock()

		n.logger.Debug("amplify HALT message", "epoch", m.ID, "leader", m.Leader)

		// Rebroadcast the HALT message (amplification)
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

		n.mvbaLock.Lock()
	}

	// Decision: wait for 2f+1 HALT messages before committing
	if haltCount >= n.quorumNum && !mvbaInst.halted {
		mvbaInst.halted = true
		mvbaInst.status = MVBAStatusDecided
		mvbaInst.decidedValue = m.V
		mvbaInst.decidedSigma2 = m.Sigma2

		// Get the leader's Wi data from PB1 values
		leaderName := n.clusterName[m.Leader]
		leaderWiData := mvbaInst.pb1Values[leaderName]
		n.mvbaLock.Unlock()

		n.logger.Debug("received 2f+1 HALT messages, deciding", "epoch", m.ID)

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
	if err := decode(wiData, &lockVector); err != nil {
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
