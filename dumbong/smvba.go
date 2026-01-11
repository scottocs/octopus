package dumbong

import (
	"fmt"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/sign"
)

// ============================================================================
// SMVBA Initialization - Key difference: uses broadcasted blocks as input
// ============================================================================

// startSMVBA initiates the SMVBA protocol for an epoch
// In Dumbo-NG, this uses blocks from the independent broadcast process
func (n *Node) startSMVBA(epoch uint64) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	if mvbaInst.status != MVBAStatusInit {
		n.mvbaLock.Unlock()
		return
	}
	mvbaInst.status = MVBAStatusPB1
	currentView := mvbaInst.view
	n.mvbaLock.Unlock()

	// Collect n-f blocks from broadcast process as Wi
	n.broadcastLock.RLock()
	epochBlocks := n.receivedBlocks[epoch]
	blockVector := make([]*Block, 0, len(epochBlocks))
	for _, block := range epochBlocks {
		blockVector = append(blockVector, block)
	}
	n.broadcastLock.RUnlock()

	// Start SMVBA PB1: broadcast our Wi (vector of received blocks)
	pb1Inst := n.getOrCreateSMVBAPB1(epoch, currentView)

	// Start listener for PB1 outputs (before broadcasting)
	go n.listenSMVBAPB1Outputs(epoch, pb1Inst)

	// Encode Wi
	data, err := utils.Encode(blockVector)
	if err != nil {
		n.Logger.Error("failed to encode block vector Wi for SMVBA", "epoch", epoch, "error", err)
		return
	}

	// Calculate unique data sequence number
	dataSN := epoch*uint64(n.NodeNum) + n.Index

	n.Logger.Debug("starting SMVBA with block vector", "epoch", epoch, "dataSN", dataSN, "blockCount", len(blockVector))

	if err := pb1Inst.BroadcastVALMsg(n.PrivateKey, dataSN, data, nil); err != nil {
		n.Logger.Error("failed to broadcast in SMVBA PB1", "epoch", epoch, "error", err)
		return
	}
}

// ============================================================================
// SPB Phase 1 (PB1) - Broadcast Block Vector Wi
// ============================================================================

// handleSMVBAPB1Val, handleSMVBAPB1Echo are in msg_handle.go

// listenSMVBAPB1Outputs listens for SMVBA PB1 outputs
func (n *Node) listenSMVBAPB1Outputs(epoch uint64, pb1Inst *pb.ProvableBroadcaster) {
	valueCh := pb1Inst.ReturnValueChan()
	lockCh := pb1Inst.ReturnLockChan()

	// Listen for PB1 lock outputs (proposer path)
	go func() {
		for lock := range lockCh {
			n.onSMVBAPB1LockReceived(epoch, lock)
		}
	}()

	// Listen for PB1 value outputs (non-proposer path)
	go func() {
		for value := range valueCh {
			n.onSMVBAPB1ValueReceived(epoch, value)
		}
	}()
}

// onSMVBAPB1LockReceived is called when SMVBA PB1 lock is received
func (n *Node) onSMVBAPB1LockReceived(epoch uint64, lock pb.LockOutput) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	if len(mvbaInst.lockedValue) == 0 {
		mvbaInst.lockedValue = lock.ValueHash
		mvbaInst.lockedSigma1 = lock.LockSig
	}
	alreadyStartedPB2 := mvbaInst.status >= MVBAStatusPB2
	currentView := mvbaInst.view
	n.mvbaLock.Unlock()

	// Start PB2 with (vs, 锜?) as input
	if !alreadyStartedPB2 {
		go n.startSMVBAPB2(epoch, currentView, lock.Proposer, lock.ValueHash, lock.LockSig)
	}
}

// onSMVBAPB1ValueReceived is called when SMVBA PB1 value is received
func (n *Node) onSMVBAPB1ValueReceived(epoch uint64, value pb.ValueOutput) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	// Compute hash of the value
	valueHash := utils.HashBytes(value.Data)

	// Save the value from PB1
	n.mvbaLock.Lock()
	mvbaInst.pb1Values[value.Proposer] = value.Data

	if len(mvbaInst.lockedValue) == 0 {
		mvbaInst.lockedValue = valueHash
	}
	n.mvbaLock.Unlock()
}

// ============================================================================
// SPB Phase 2 (PB2) - Broadcast Value Hash with 锜?
// ============================================================================

// startSMVBAPB2 starts the second phase of SPB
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

	// Input (vs, 锜?) to PB2
	dataSN := epoch*uint64(n.NodeNum) + n.Index

	if err := pb2Inst.BroadcastVALMsg(n.PrivateKey, dataSN, valueHash, sigma1); err != nil {
		n.Logger.Error("failed to broadcast in SMVBA PB2", "epoch", epoch, "error", err)
		return
	}
}

// handleSMVBAPB2Val, handleSMVBAPB2Echo are in msg_handle.go

// listenSMVBAPB2Outputs listens for SMVBA PB2 outputs
func (n *Node) listenSMVBAPB2Outputs(epoch uint64, pb2Inst *pb.ProvableBroadcaster, proposer string) {
	valueCh := pb2Inst.ReturnValueChan()
	lockCh := pb2Inst.ReturnLockChan()

	// Listen for PB2 lock outputs
	go func() {
		for lock := range lockCh {
			n.onSMVBAPB2LockReceived(epoch, lock)
		}
	}()

	// Listen for PB2 value outputs
	go func() {
		for value := range valueCh {
			_ = value
		}
	}()
}

// onSMVBAPB2LockReceived is called when SMVBA PB2 lock is received
func (n *Node) onSMVBAPB2LockReceived(epoch uint64, lock pb.LockOutput) {
	finishMsg := FINISHMsg{
		Proposer: lock.Proposer,
		ID:       epoch,
		View:     0,
		V:        lock.ValueHash,
		Sigma:    lock.LockSig,
	}

	if err := n.broadcastFinishMsg(&finishMsg); err != nil {
		n.Logger.Error("failed to broadcast FINISH", "epoch", epoch, "error", err)
	}
}

// handleFinishMsg handles incoming FINISH messages
func (n *Node) handleFinishMsg(m *FINISHMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	alreadyStartedSMVBALE := false

	n.mvbaLock.Lock()
	if mvbaInst.status == MVBAStatusDone || mvbaInst.leaderDecided {
		alreadyStartedSMVBALE = true
	}

	if mvbaInst.status == MVBAStatusPB1 {
		mvbaInst.status = MVBAStatusFinish
	}
	mvbaInst.pb2ValueReceived[m.Proposer] = m
	receivedCount := len(mvbaInst.pb2ValueReceived)

	if receivedCount >= n.QuorumNum && !alreadyStartedSMVBALE {
		mvbaInst.status = MVBAStatusDone
		finishMsgIndexs := make([]uint64, len(mvbaInst.pb2ValueReceived))
		i := 0
		for proposer := range mvbaInst.pb2ValueReceived {
			finishMsgIndexs[i] = n.ClusterIndex[proposer]
			i++
		}
		n.Logger.Debug("received n-f FINISH messages from"+fmt.Sprint(finishMsgIndexs)+", starting leader election", "epoch", m.ID)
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
	if mvbaInst.status != MVBAStatusDone || mvbaInst.leaderDecided {
		n.mvbaLock.Unlock()
		return
	}
	currentView := mvbaInst.view
	n.mvbaLock.Unlock()

	leInst := n.getOrCreateSMVBALE(epoch, currentView)

	// Start listener before starting election
	go n.listenLeaderDecision(epoch, leInst)

	// Send DONE message
	doneMsg := DONEMsg{
		Proposer: n.Name,
		ID:       epoch,
		View:     currentView,
		Share:    nil,
	}

	if err := n.broadcastDoneMsg(&doneMsg); err != nil {
		n.Logger.Error("failed to broadcast DONE", "epoch", epoch, "error", err)
	}

	n.Logger.Debug("started leader election and sent DONE", "epoch", epoch)

	// Start election
	if err := leInst.StartElection(n.PrivateKey, epoch); err != nil {
		n.Logger.Error("failed to start leader election", "epoch", epoch, "error", err)
		return
	}
}

// listenLeaderDecision listens for leader election results
func (n *Node) listenLeaderDecision(epoch uint64, leInst *le.LeaderElection) {
	decideCh := leInst.ReturnDecisionChan()

	for decision := range decideCh {
		n.Logger.Debug("leader elected", "epoch", epoch, "leader", decision.Leader)
		n.onLeaderElected(epoch, decision)
		return
	}
}

// onLeaderElected is called when a leader is elected
func (n *Node) onLeaderElected(epoch uint64, decision le.LeaderDecision) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	mvbaInst.leaderDecided = true
	leaderIdx := n.ClusterIndex[decision.Leader]
	mvbaInst.electedLeader = leaderIdx
	n.mvbaLock.Unlock()

	// Enter PreVote phase
	go n.enterVotingPhase(epoch)
}

// handleDoneMsg handles incoming DONE messages
func (n *Node) handleDoneMsg(m *DONEMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)

	n.mvbaLock.Lock()
	if mvbaInst.status >= MVBAStatusDone {
		n.mvbaLock.Unlock()
		return
	}

	mvbaInst.doneReceived[m.Proposer] = true
	receivedCount := len(mvbaInst.doneReceived)

	f := n.NodeNum - n.QuorumNum
	if receivedCount >= f+1 {
		mvbaInst.status = MVBAStatusDone
		n.Logger.Debug("received f+1 DONE messages, starting leader election", "epoch", m.ID, "received", receivedCount, "f", f)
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

	leaderName := n.ClusterName[leader]
	finishMsg, hasFinishFromLeader := mvbaInst.pb2ValueReceived[leaderName]

	if hasFinishFromLeader {
		// Short-cut path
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
			finishMsgIndexs[i] = n.ClusterIndex[proposer]
			i++
		}
		n.Logger.Debug("short-cut: receive Finish from:"+fmt.Sprint(finishMsgIndexs)+", sending HALT",
			"epoch", epoch, "leader", leaderName)

		haltMsg := HALTMsg{
			Proposer: n.Name,
			ID:       epoch,
			View:     0,
			Leader:   leader,
			V:        finishMsg.V,
			Sigma2:   finishMsg.Sigma,
		}

		if err := n.broadcastHaltMsg(&haltMsg); err != nil {
			n.Logger.Error("failed to broadcast HALT in short-cut", "epoch", epoch, "error", err)
			return
		}

		n.commitBlocksFromWi(epoch, leaderWiData)

		select {
		case n.nextEpoch <- epoch + 1:
		default:
		}
		return
	}

	hasLock := len(mvbaInst.lockedValue) > 0
	lockedValue := mvbaInst.lockedValue
	lockedSigma := mvbaInst.lockedSigma1
	n.mvbaLock.Unlock()

	if hasLock {
		n.sendPreVoteYes(epoch, leader, lockedValue, lockedSigma)
	} else {
		n.sendPreVoteNo(epoch, leader)
	}
}

// sendPreVoteYes sends a PreVote-Yes message
func (n *Node) sendPreVoteYes(epoch uint64, leader uint64, v []byte, sigma []byte) {
	n.Logger.Debug("sending PreVote-Yes with lock", "epoch", epoch, "leader", leader)
	prevoteMsg := PREVOTEMsg{
		Proposer: n.Name,
		ID:       epoch,
		View:     0,
		Leader:   leader,
		Yes:      true,
		V:        v,
		Sigma:    sigma,
		NoShare:  nil,
	}
	if err := n.broadcastPreVoteMsg(&prevoteMsg); err != nil {
		n.Logger.Error("failed to broadcast PreVote-Yes", "epoch", epoch, "error", err)
	}
}

// sendPreVoteNo sends a PreVote-No message with threshold signature share
func (n *Node) sendPreVoteNo(epoch uint64, leader uint64) {
	n.Logger.Debug("sending PreVote-No (no lock)", "epoch", epoch, "leader", leader)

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
		n.Logger.Error("failed to encode digest for PreVote-No share", "epoch", epoch, "error", err)
		return
	}

	noShare := sign.SignTSPartial(n.TsPrivateKey, noDigestBytes)

	prevoteMsg := PREVOTEMsg{
		Proposer: n.Name,
		ID:       epoch,
		View:     0,
		Leader:   leader,
		Yes:      false,
		V:        nil,
		Sigma:    nil,
		NoShare:  noShare,
	}
	if err := n.broadcastPreVoteMsg(&prevoteMsg); err != nil {
		n.Logger.Error("failed to broadcast PreVote-No", "epoch", epoch, "error", err)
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
		if len(m.V) > 0 && len(mvbaInst.lockedValue) == 0 {
			mvbaInst.lockedValue = m.V
			mvbaInst.lockedSigma1 = m.Sigma
		}
	} else {
		mvbaInst.prevoteNoCount++
	}

	yesCount := mvbaInst.prevoteYesCount
	noCount := mvbaInst.prevoteNoCount
	threshold := n.QuorumNum
	alreadyVoted := mvbaInst.status >= MVBAStatusVote
	n.mvbaLock.Unlock()

	if yesCount >= threshold && !alreadyVoted {
		n.Logger.Debug("received 2f+1 PreVote-Yes", "epoch", m.ID)
		go n.sendVoteYes(m.ID, m.Leader, m.V, m.Sigma)
	} else if noCount >= threshold && !alreadyVoted {
		n.Logger.Debug("received 2f+1 PreVote-No", "epoch", m.ID)
		go n.sendVoteNo(m.ID, m.Leader, m.NoShare)
	}
}

// sendVoteYes sends a Vote-Yes message
func (n *Node) sendVoteYes(epoch uint64, leader uint64, v []byte, sigma1 []byte) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	if mvbaInst.status >= MVBAStatusVote {
		n.mvbaLock.Unlock()
		return
	}
	mvbaInst.status = MVBAStatusVote
	n.mvbaLock.Unlock()

	n.Logger.Debug("sending Vote-Yes", "epoch", epoch, "leader", leader)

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
		n.Logger.Error("failed to encode digest for Stage2Share", "epoch", epoch, "error", err)
		return
	}

	stage2Share := sign.SignTSPartial(n.TsPrivateKey, digestBytes)

	voteMsg := VOTEMsg{
		Proposer:      n.Name,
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
		n.Logger.Error("failed to broadcast Vote-Yes", "epoch", epoch, "error", err)
	}
}

// sendVoteNo sends a Vote-No message
func (n *Node) sendVoteNo(epoch uint64, leader uint64, noShare []byte) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	if mvbaInst.status >= MVBAStatusVote {
		n.mvbaLock.Unlock()
		return
	}
	mvbaInst.status = MVBAStatusVote

	var preVoteNoShares [][]byte
	for _, prevote := range mvbaInst.prevoteReceived {
		if !prevote.Yes && len(prevote.NoShare) > 0 {
			preVoteNoShares = append(preVoteNoShares, prevote.NoShare)
		}
	}
	n.mvbaLock.Unlock()

	n.Logger.Debug("sending Vote-No", "epoch", epoch, "leader", leader, "noShareCount", len(preVoteNoShares))

	var sigmaPN []byte
	if len(preVoteNoShares) >= n.QuorumNum {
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
			n.Logger.Error("failed to encode digest for 锜絖PN aggregation", "epoch", epoch, "error", err)
			return
		}

		sigmaPN = sign.AssembleIntactTSPartial(preVoteNoShares, n.TsPublicKey, noDigestBytes, n.QuorumNum, n.NodeNum)
		n.Logger.Debug("successfully aggregated 锜絖PN from PreVote-No shares", "epoch", epoch)
	} else {
		n.Logger.Warn("insufficient PreVote-No shares for 锜絖PN aggregation", "epoch", epoch, "have", len(preVoteNoShares), "need", n.QuorumNum)
		sigmaPN = []byte{}
	}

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
		n.Logger.Error("failed to encode digest for Unlocked share", "epoch", epoch, "error", err)
		return
	}

	unlockedShare := sign.SignTSPartial(n.TsPrivateKey, unlockedDigestBytes)

	voteMsg := VOTEMsg{
		Proposer:      n.Name,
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
		n.Logger.Error("failed to broadcast Vote-No", "epoch", epoch, "error", err)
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
		if len(m.Stage2Share) > 0 {
			mvbaInst.stage2Shares[m.Proposer] = m.Stage2Share
		}
		if len(m.V) > 0 && len(mvbaInst.decidedValue) == 0 {
			mvbaInst.decidedValue = m.V
			mvbaInst.decidedSigma2 = m.Sigma1
		}
	} else {
		mvbaInst.voteNoCount++
	}

	yesCount := mvbaInst.voteYesCount
	noCount := mvbaInst.voteNoCount
	threshold := n.QuorumNum
	alreadyHalted := mvbaInst.status >= MVBAStatusHalt

	var stage2ShareList [][]byte
	var decidedValue []byte
	if yesCount >= threshold {
		for _, share := range mvbaInst.stage2Shares {
			stage2ShareList = append(stage2ShareList, share)
		}
		decidedValue = mvbaInst.decidedValue
	}
	n.mvbaLock.Unlock()

	if yesCount >= threshold && !alreadyHalted {
		n.Logger.Debug("received 2f+1 Vote-Yes, aggregating 锜絖2", "epoch", m.ID, "shareCount", len(stage2ShareList))
		go n.sendHaltWithAggregation(m.ID, m.Leader, decidedValue, stage2ShareList)
	} else if noCount >= threshold && !alreadyHalted {
		n.Logger.Debug("received 2f+1 Vote-No, initiating view change", "epoch", m.ID, "currentView", m.View)
		go n.handleViewChange(m.ID, m.View, m.Leader)
	}
}

// sendHaltWithAggregation aggregates 锜絖2 and sends HALT
func (n *Node) sendHaltWithAggregation(epoch uint64, leader uint64, v []byte, stage2Shares [][]byte) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	if mvbaInst.status >= MVBAStatusHalt {
		n.mvbaLock.Unlock()
		return
	}
	mvbaInst.status = MVBAStatusHalt
	mvbaInst.haltSent = true

	leaderName := n.ClusterName[leader]
	leaderWiData := mvbaInst.pb1Values[leaderName]
	n.mvbaLock.Unlock()

	var sigma2 []byte
	if len(stage2Shares) > 0 {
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
			n.Logger.Error("failed to encode digest for 锜絖2 aggregation", "epoch", epoch, "error", err)
			return
		}

		sigma2 = sign.AssembleIntactTSPartial(stage2Shares, n.TsPublicKey, digestBytes, n.QuorumNum, n.NodeNum)
	} else {
		n.Logger.Error("no Stage2Shares to aggregate", "epoch", epoch)
		return
	}

	n.Logger.Debug("aggregated 锜絖2, sending HALT and decide", "epoch", epoch)

	haltMsg := HALTMsg{
		Proposer: n.Name,
		ID:       epoch,
		View:     0,
		Leader:   leader,
		V:        v,
		Sigma2:   sigma2,
	}

	if err := n.broadcastHaltMsg(&haltMsg); err != nil {
		n.Logger.Error("failed to broadcast HALT", "epoch", epoch, "error", err)
		return
	}

	n.mvbaLock.Lock()
	mvbaInst.halted = true
	mvbaInst.status = MVBAStatusDecided
	mvbaInst.decidedValue = v
	mvbaInst.decidedSigma2 = sigma2
	n.mvbaLock.Unlock()

	n.commitBlocksFromWi(epoch, leaderWiData)

	select {
	case n.nextEpoch <- epoch + 1:
	default:
	}
}

// handleViewChange handles view change
func (n *Node) handleViewChange(epoch uint64, currentView uint64, leader uint64) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.Lock()
	if mvbaInst.status >= MVBAStatusHalt {
		n.mvbaLock.Unlock()
		return
	}

	var voteNoShares [][]byte
	for _, vote := range mvbaInst.voteReceived {
		if !vote.Yes && len(vote.UnlockedShare) > 0 {
			voteNoShares = append(voteNoShares, vote.UnlockedShare)
		}
	}

	currentInput := mvbaInst.currentViewInput
	n.mvbaLock.Unlock()

	var sigmaVN []byte
	if len(voteNoShares) >= n.QuorumNum {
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
			n.Logger.Error("failed to encode digest for 锜絖VN aggregation", "epoch", epoch, "error", err)
			return
		}

		sigmaVN = sign.AssembleIntactTSPartial(voteNoShares, n.TsPublicKey, unlockedDigestBytes, n.QuorumNum, n.NodeNum)
		n.Logger.Debug("aggregated 锜絖VN from Vote-No shares", "epoch", epoch, "view", currentView)
	} else {
		n.Logger.Warn("insufficient Vote-No shares for 锜絖VN aggregation", "epoch", epoch, "have", len(voteNoShares), "need", n.QuorumNum)
		return
	}

	n.mvbaLock.Lock()
	mvbaInst.view++
	newView := mvbaInst.view

	n.Logger.Debug("view change: entering new view",
		"epoch", epoch,
		"oldView", currentView,
		"newView", newView,
		"sigmaVN", len(sigmaVN) > 0)

	n.resetViewState(mvbaInst)
	n.mvbaLock.Unlock()

	go n.startNewView(epoch, newView, currentInput)
}

// startNewView starts a new view after view change
func (n *Node) startNewView(epoch uint64, view uint64, inputValue []byte) {
	n.Logger.Debug("starting new view with SPB", "epoch", epoch, "view", view)

	pb1Inst := n.getOrCreateSMVBAPB1(epoch, view)
	go n.listenSMVBAPB1Outputs(epoch, pb1Inst)

	dataSN := epoch*uint64(n.NodeNum) + n.Index + view*1000

	if err := pb1Inst.BroadcastVALMsg(n.PrivateKey, dataSN, inputValue, nil); err != nil {
		n.Logger.Error("failed to broadcast in new view PB1", "epoch", epoch, "view", view, "error", err)
		return
	}
}

// handleHaltMsg handles HALT messages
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

	if mvbaInst.leaderDecided && m.Leader != mvbaInst.electedLeader {
		n.Logger.Warn("received HALT for wrong leader", "epoch", m.ID, "haltLeader", m.Leader, "electedLeader", mvbaInst.electedLeader)
		n.mvbaLock.Unlock()
		return
	}

	if m.Sigma2 == nil || len(m.Sigma2) == 0 {
		n.Logger.Warn("received HALT message without 锜絖2", "epoch", m.ID, "proposer", m.Proposer)
		n.mvbaLock.Unlock()
		return
	}

	leaderName := n.ClusterName[m.Leader]
	leaderDataSN := m.ID*uint64(n.NodeNum) + m.Leader

	echoDigest := pb.EchoDigest{
		Tag:       "LOCK",
		Proposer:  leaderName,
		DataSN:    leaderDataSN,
		ValueHash: m.V,
	}
	digestBytes, err := utils.Encode(echoDigest)
	if err != nil {
		n.Logger.Error("failed to encode PB Echo digest for 锜絖2 verification", "epoch", m.ID, "error", err)
		n.mvbaLock.Unlock()
		return
	}

	ok, verifyErr := sign.VerifyTS(n.TsPublicKey, digestBytes, m.Sigma2)
	if verifyErr != nil || !ok {
		n.Logger.Warn("invalid PB Lock signature 锜絖2 in HALT message",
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

	if haltCount >= n.QuorumNum && !mvbaInst.halted {
		mvbaInst.halted = true
		mvbaInst.status = MVBAStatusDecided
		mvbaInst.decidedValue = m.V
		mvbaInst.decidedSigma2 = m.Sigma2

		leaderName := n.ClusterName[m.Leader]
		leaderWiData := mvbaInst.pb1Values[leaderName]
		n.mvbaLock.Unlock()

		n.Logger.Debug("received 2f+1 HALT messages, amplifying and deciding", "epoch", m.ID)

		if !haltSent {
			amplifyMsg := HALTMsg{
				Proposer: n.Name,
				ID:       m.ID,
				View:     m.View,
				Leader:   m.Leader,
				V:        m.V,
				Sigma2:   m.Sigma2,
			}
			if err := n.broadcastHaltMsg(&amplifyMsg); err != nil {
				n.Logger.Error("failed to amplify HALT", "epoch", m.ID, "error", err)
			}
		}

		n.commitBlocksFromWi(m.ID, leaderWiData)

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

// commitBlocksFromWi decodes Wi data and commits blocks in the lock vector
func (n *Node) commitBlocksFromWi(epoch uint64, wiData []byte) {
	if len(wiData) == 0 {
		n.Logger.Warn("no Wi data to decode, cannot commit blocks", "epoch", epoch)
		return
	}

	// Decode Wi (block vector)
	var blockVector []*Block
	if err := utils.Decode(wiData, &blockVector); err != nil {
		n.Logger.Error("failed to decode Wi data", "epoch", epoch, "error", err)
		return
	}

	// Commit all blocks in Wi
	for _, block := range blockVector {
		n.commitBlock(epoch, block)
	}

	n.Logger.Debug("committed blocks from Wi", "epoch", epoch, "blockCount", len(blockVector))
}
