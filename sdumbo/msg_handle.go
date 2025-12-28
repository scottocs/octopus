package sdumbo

import (
	"fmt"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/sign"
)

// HandleMsgLoop is the main message handling loop
func (n *Node) HandleMsgLoop() {
	msgCh := n.trans.MsgChan()

	for msgWithSig := range msgCh {
		if n.isFaulty {
			continue
		}

		// Dispatch based on message type
		var signer string
		var handle func()
		var onVerifyFail func()

		switch msgWithSig.RpcType {
		case PBVALTag:
			if m, ok := msgWithSig.Msg.(pb.VALMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify PB VAL signature", "epoch", m.DataSN, "sender", m.Proposer)
				}
				handle = func() { go n.handlePBVal(&m) }
			}
		case PBECHOTag:
			if m, ok := msgWithSig.Msg.(pb.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify PB ECHO signature", "epoch", m.DataSN, "sender", m.Sender)
				}
				handle = func() { go n.handlePBEcho(&m) }
			}
		case FINALTAG:
			if m, ok := msgWithSig.Msg.(FINALMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify FINAL signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleFinalMsg(&m) }
			}
		case SMVBA_PB1_VALTag:
			if m, ok := msgWithSig.Msg.(pb.VALMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify SMVBA PB1 VAL signature", "epoch", m.DataSN, "sender", m.Proposer)
				}
				handle = func() { go n.handleSMVBAPB1Val(&m) }
			}
		case SMVBA_PB1_ECHOTag:
			if m, ok := msgWithSig.Msg.(pb.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify SMVBA PB1 ECHO signature", "epoch", m.DataSN, "sender", m.Sender)
				}
				handle = func() { go n.handleSMVBAPB1Echo(&m) }
			}
		case SMVBA_PB2_VALTag:
			if m, ok := msgWithSig.Msg.(pb.VALMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify SMVBA PB2 VAL signature", "epoch", m.DataSN, "sender", m.Proposer)
				}
				handle = func() { go n.handleSMVBAPB2Val(&m) }
			}
		case SMVBA_PB2_ECHOTag:
			if m, ok := msgWithSig.Msg.(pb.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify SMVBA PB2 ECHO signature", "epoch", m.DataSN, "sender", m.Sender)
				}
				handle = func() { go n.handleSMVBAPB2Echo(&m) }
			}
		case SMVBA_FINISHTag:
			if m, ok := msgWithSig.Msg.(FINISHMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify FINISH signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleFinishMsg(&m) }
			}
		case SMVBA_LE_SHARETag:
			if m, ok := msgWithSig.Msg.(le.SHAREMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.logger.Error("fail to verify LE SHARE signature", "lename", m.Lename, "sender", m.Sender)
				}
				handle = func() { go n.handleLEShareMsg(&m) }
			}
		case SMVBA_DONETag:
			if m, ok := msgWithSig.Msg.(DONEMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify DONE signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleDoneMsg(&m) }
			}
		case SMVBA_PREVOTETag:
			if m, ok := msgWithSig.Msg.(PREVOTEMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify PREVOTE signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handlePreVoteMsg(&m) }
			}
		case SMVBA_VOTETag:
			if m, ok := msgWithSig.Msg.(VOTEMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify VOTE signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleVoteMsg(&m) }
			}
		case SMVBA_HALTTag:
			if m, ok := msgWithSig.Msg.(HALTMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify HALT signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleHaltMsg(&m) }
			}
		case CALLHELPTag:
			if m, ok := msgWithSig.Msg.(CALLHELPMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify CALLHELP signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleCallHelpMsg(&m) }
			}
		case HELPTag:
			if m, ok := msgWithSig.Msg.(HELPMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.logger.Error("fail to verify HELP signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleHelpMsg(&m) }
			}
		}

		if handle == nil {
			continue
		}

		// Verify signature
		if !n.verifySigED25519(signer, msgWithSig.Msg, msgWithSig.Sig) {
			if onVerifyFail != nil {
				onVerifyFail()
			}
			continue
		}

		// Execute handler
		handle()
	}
}

// handlePBVal handles incoming PB VAL messages during broadcast phase
func (n *Node) handlePBVal(m *pb.VALMsg) {
	// Calculate epoch from DataSN: DataSN = epoch*nodeNum + nodeIndex
	epoch := m.DataSN / uint64(n.nodeNum)
	pbInst := n.getOrCreatePBInstance(epoch)
	pbInst.HandlePBValMsg(n.privateKey, m)
}

// handlePBEcho handles incoming PB ECHO messages during broadcast phase
func (n *Node) handlePBEcho(m *pb.ECHOMsg) {
	// Calculate epoch from DataSN: DataSN = epoch*nodeNum + nodeIndex
	epoch := m.DataSN / uint64(n.nodeNum)
	pbInst := n.getOrCreatePBInstance(epoch)
	pbInst.HandlePBEchoMsg(m)
}

// handleFinalMsg handles incoming FINAL messages
func (n *Node) handleFinalMsg(m *FINALMsg) {
	//n.logger.Debug("received FINAL", "epoch", m.ID, "proposer", m.Proposer)

	mvbaInst := n.getOrCreateMVBAInstance(m.ID)

	n.mvbaLock.Lock()
	// Check if already started to avoid duplicate processing
	if mvbaInst.status != MVBAStatusInit {
		n.mvbaLock.Unlock()
		return
	}

	// Store the complete FINAL message with lock proof
	mvbaInst.pb1LockReceived[m.Proposer] = m
	receivedCount := len(mvbaInst.pb1LockReceived)

	// When we have n-f FINAL messages, start SMVBA (only once)
	if receivedCount >= n.quorumNum {
		// Mark status as PB1 immediately to prevent duplicate starts
		mvbaInst.status = MVBAStatusPB1
		n.logger.Debug("received n-f FINAL messages, starting SMVBA", "epoch", m.ID)
		n.mvbaLock.Unlock()
		go n.startSMVBA(m.ID)
		return
	}
	n.mvbaLock.Unlock()
}

// startSMVBA initiates the SMVBA protocol for an epoch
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

	n.logger.Debug("start SMVBA with lock vector ", "Wi", lockVectorIndexs, "epoch", epoch, "dataSN", dataSN, "lockCount", len(lockVector))

	if err := pb1Inst.BroadcastVALMsg(n.privateKey, dataSN, data, nil); err != nil {
		n.logger.Error("failed to broadcast in SMVBA PB1", "epoch", epoch, "error", err)
		return
	}

}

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
			//n.logger.Debug("SMVBA PB1 lock received", "epoch", epoch, "proposer", lock.Proposer)
			n.onSMVBAPB1LockReceived(epoch, lock)
		}
	}()

	// Listen for PB1 value outputs (non-proposer path: line 8 of Algorithm 2)
	go func() {
		for value := range valueCh {
			//n.logger.Debug("SMVBA PB1 value received", "epoch", epoch, "proposer", value.Proposer)
			n.onSMVBAPB1ValueReceived(epoch, value)
		}
	}()
}

// onSMVBAPB1LockReceived is called when SMVBA PB1 lock is received (Algorithm 2, line 5)
// This is the proposer path: after PB1 outputs lock, input to PB2
func (n *Node) onSMVBAPB1LockReceived(epoch uint64, lock pb.LockOutput) {
	//n.logger.Debug("sDumbo-"+n.name+": SMVBA PB1 lock received", "epoch", epoch, "proposer", lock.Proposer)

	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	// Save the locked value from PB1 (h1, σ1)
	n.mvbaLock.Lock()
	if len(mvbaInst.lockedValue) == 0 {
		mvbaInst.lockedValue = lock.ValueHash
		mvbaInst.lockedSigma1 = lock.LockSig
		//n.logger.Debug("saved SMVBA PB1 lock", "epoch", epoch, "proposer", lock.Proposer)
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
	//n.logger.Debug("sDumbo-"+n.name+": SMVBA PB1 value received", "epoch", epoch, "proposer", value.Proposer)

	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	// Compute hash of the value
	valueHash := hashBytes(value.Data)

	// Save the value from PB1
	n.mvbaLock.Lock()
	// Save the Wi data (value.Data contains the encoded lock vector)
	mvbaInst.pb1Values[value.Proposer] = value.Data

	if len(mvbaInst.lockedValue) == 0 {
		mvbaInst.lockedValue = valueHash
		// Note: In the algorithm, line 8-9, we output Lock := (vs, σ1)
		// But we don't have σ1 from value output, only from lock output
		// This might need to be handled differently in the actual implementation
	}
	n.mvbaLock.Unlock()

	// According to Algorithm 2 line 9, output Lock := (vs, σ1)
	// In this implementation, we implicitly have the lock since PB2 will provide it
}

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

	//n.logger.Debug("started SMVBA PB2", "epoch", epoch, "proposer", proposer, "dataSN", dataSN)
}

// listenSMVBAPB2Outputs listens for SMVBA PB2 outputs
func (n *Node) listenSMVBAPB2Outputs(epoch uint64, pb2Inst *pb.ProvableBroadcaster, proposer string) {
	valueCh := pb2Inst.ReturnValueChan()
	lockCh := pb2Inst.ReturnLockChan()

	// Listen for PB2 lock outputs (Algorithm 2, line 6-7: output Finish)
	go func() {
		for lock := range lockCh {
			//n.logger.Debug("SMVBA PB2 lock received", "epoch", epoch, "proposer", lock.Proposer)
			n.onSMVBAPB2LockReceived(epoch, lock)
		}
	}()

	// Listen for PB2 value outputs
	go func() {
		for value := range valueCh {
			//n.logger.Debug("SMVBA PB2 value received", "epoch", epoch, "proposer", value.Proposer)
			// PB2 value outputs - just track for completeness
			_ = value
		}
	}()
}

// onSMVBAPB2LockReceived is called when SMVBA PB2 lock is received (Algorithm 2, line 7)
// Output Finish := (vs, σ2)
func (n *Node) onSMVBAPB2LockReceived(epoch uint64, lock pb.LockOutput) {
	//n.logger.Debug("sDumbo-"+n.name+": SMVBA PB2 lock received", "epoch", epoch, "proposer", lock.Proposer)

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

// handleFinishMsg handles incoming FINISH messages (PB2 VAL equivalent)
func (n *Node) handleFinishMsg(m *FINISHMsg) {
	//n.logger.Debug("received FINISH", "epoch", m.ID, "proposer", m.Proposer, "view", m.View)

	mvbaInst := n.getOrCreateMVBAInstance(m.ID)

	n.mvbaLock.Lock()
	// Check if already started LE to avoid duplicate processing
	if mvbaInst.status == MVBAStatusDone || mvbaInst.leaderDecided {
		n.mvbaLock.Unlock()
		return
	}

	if mvbaInst.status == MVBAStatusPB1 {
		mvbaInst.status = MVBAStatusFinish
	}
	// Store the complete FINISH message
	mvbaInst.pb2ValueReceived[m.Proposer] = m
	receivedCount := len(mvbaInst.pb2ValueReceived)

	// When we receive n-f FINISH messages, start leader election (only once)
	if receivedCount >= n.quorumNum {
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

	// Immediately send DONE message together with Election's SHARE message (Algorithm line 5-9)
	// This ensures other honest nodes will also invoke Election once receiving f+1 Done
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
	// Extract the epoch by finding "sDumbo-r" prefix and parsing the number after it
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

	// Upon Election returns ℓ, immediately enter PreVote phase (Algorithm line 10)
	// Note: Done message was already sent when starting Election
	go n.enterVotingPhase(epoch)
}

// handleDoneMsg handles incoming DONE messages
func (n *Node) handleDoneMsg(m *DONEMsg) {
	//n.logger.Debug("received DONE", "epoch", m.ID, "proposer", m.Proposer)

	mvbaInst := n.getOrCreateMVBAInstance(m.ID)

	n.mvbaLock.Lock()
	// If already decided or election started, ignore further DONE messages
	if mvbaInst.status >= MVBAStatusDone {
		n.mvbaLock.Unlock()
		return
	}

	mvbaInst.doneReceived[m.Proposer] = true
	receivedCount := len(mvbaInst.doneReceived)

	// When we receive f+1 DONE messages, start Election if not started yet (Algorithm line 5-9)
	// "all other honest nodes will also invoke the Election protocol once receiving f+1 Done"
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

	// Short-cut mechanism (Algorithm line 10-11): Check if we received a valid Finish from leader ℓ
	// If yes, immediately multicast Halt and exit the protocol
	leaderName := n.clusterName[leader]
	finishMsg, hasFinishFromLeader := mvbaInst.pb2ValueReceived[leaderName]

	if hasFinishFromLeader {
		// Short-cut: We already have Finish from the elected leader
		// Immediately send HALT and decide
		n.logger.Debug("short-cut: received Finish, sending HALT immediately",
			"epoch", epoch, "leader", leaderName)

		// Use the value and sigma2 from the leader's FINISH message
		decidedValue := finishMsg.V
		decidedSigma2 := finishMsg.Sigma

		// Get the leader's Wi data from PB1 values
		leaderWiData := mvbaInst.pb1Values[leaderName]

		mvbaInst.status = MVBAStatusHalt
		mvbaInst.halted = true
		mvbaInst.status = MVBAStatusDecided
		mvbaInst.decidedValue = decidedValue
		mvbaInst.decidedSigma2 = decidedSigma2
		n.mvbaLock.Unlock()

		// Send HALT message with the Finish proof
		haltMsg := HALTMsg{
			Proposer: n.name,
			ID:       epoch,
			View:     0,
			Leader:   leader,
			V:        decidedValue,
			Sigma2:   decidedSigma2, // sigma2 from Finish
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

	// No short-cut: Enter normal PreVote phase (Algorithm line 12-16)
	hasLock := len(mvbaInst.lockedValue) > 0
	lockedValue := mvbaInst.lockedValue
	lockedSigma := mvbaInst.lockedSigma1
	n.mvbaLock.Unlock()

	// Send PreVote message
	if hasLock {
		// If SPB[(id, R, ℓ)] already returns Lock, vote Yes
		n.logger.Debug("sending PreVote-Yes with lock", "epoch", epoch, "leader", leader)
		prevoteMsg := PREVOTEMsg{
			Proposer: n.name,
			ID:       epoch,
			View:     0,
			Leader:   leader,
			Yes:      true,
			V:        lockedValue,
			Sigma:    lockedSigma,
			NoShare:  nil,
		}
		if err := n.broadcastPreVoteMsg(&prevoteMsg); err != nil {
			n.logger.Error("failed to broadcast PreVote-Yes", "epoch", epoch, "error", err)
		}
	} else {
		// If no lock, vote No
		n.logger.Debug("sending PreVote-No (no lock)", "epoch", epoch, "leader", leader)

		// Generate NoShare: a threshold signature share on "PreVote-No" for this epoch/view/leader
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
			NoShare:  noShare, // Threshold signature share for PreVote-No
		}
		if err := n.broadcastPreVoteMsg(&prevoteMsg); err != nil {
			n.logger.Error("failed to broadcast PreVote-No", "epoch", epoch, "error", err)
		}
	}
}

// commitBlock commits a block to the ledger
func (n *Node) commitBlock(epoch uint64, block *Block) {
	n.lock.Lock()
	defer n.lock.Unlock()

	// Ensure maps exist for this epoch
	if _, exists := n.ledger.blocks[epoch]; !exists {
		n.ledger.blocks[epoch] = make(map[uint64]*Block)
	}
	if _, exists := n.ledger.blockStatus[epoch]; !exists {
		n.ledger.blockStatus[epoch] = make(map[uint64]uint8)
	}

	proposerID := block.ProposerID

	// Check if already committed
	if status, exists := n.ledger.blockStatus[epoch][proposerID]; exists && status == BlockStatusCommitted {
		return
	}

	// Store the block
	n.ledger.blocks[epoch][proposerID] = block
	n.ledger.blockStatus[epoch][proposerID] = BlockStatusCommitted

	// Update ledger heights
	if n.ledger.hList[proposerID] < epoch+1 {
		n.ledger.hList[proposerID] = epoch + 1
	}

	// Update global height to current epoch
	if n.ledger.h < epoch+1 {
		n.ledger.h = epoch + 1
	}

	latency := time.Now().UnixNano() - block.Timestamp
	n.stats.blockLatencies = append(n.stats.blockLatencies, latency)
	n.stats.commitTimes = append(n.stats.commitTimes, time.Now().UnixNano())

	n.logger.Debug("committed block", "epoch", epoch, "proposer", block.Proposer, "proposerID", proposerID)
}

// receiveBlock marks a block as received (via PB)
func (n *Node) receiveBlock(epoch uint64, block *Block) {
	n.lock.Lock()
	defer n.lock.Unlock()

	// Ensure maps exist for this epoch
	if _, exists := n.ledger.blocks[epoch]; !exists {
		n.ledger.blocks[epoch] = make(map[uint64]*Block)
	}
	if _, exists := n.ledger.blockStatus[epoch]; !exists {
		n.ledger.blockStatus[epoch] = make(map[uint64]uint8)
	}

	proposerID := block.ProposerID

	// Store as received if not already stored
	if _, exists := n.ledger.blocks[epoch][proposerID]; !exists {
		n.ledger.blocks[epoch][proposerID] = block
		n.ledger.blockStatus[epoch][proposerID] = BlockStatusReceived
		//n.logger.Debug("received block", "epoch", epoch, "proposer", block.Proposer, "proposerID", proposerID)
	}
}

// allProposersHaveCommitted checks if all n proposers have committed blocks for the given epoch
func (n *Node) allProposersHaveCommitted(epoch uint64) bool {
	if _, exists := n.ledger.blockStatus[epoch]; !exists {
		return false
	}

	committedCount := 0
	for proposerID := uint64(0); proposerID < uint64(n.nodeNum); proposerID++ {
		if status, exists := n.ledger.blockStatus[epoch][proposerID]; exists && status == BlockStatusCommitted {
			committedCount++
		}
	}

	return committedCount == n.nodeNum
}

// handlePreVoteMsg handles PREVOTE messages
func (n *Node) handlePreVoteMsg(m *PREVOTEMsg) {
	//n.logger.Debug("received PREVOTE", "epoch", m.ID, "proposer", m.Proposer, "leader", m.Leader, "yes", m.Yes)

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

// handleVoteMsg handles VOTE messages
func (n *Node) handleVoteMsg(m *VOTEMsg) {
	//n.logger.Debug("received VOTE", "epoch", m.ID, "proposer", m.Proposer, "leader", m.Leader, "yes", m.Yes)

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
			mvbaInst.decidedSigma2 = m.Sigma1 // This is actually σ_1 from PreVote, save for reference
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

	// If we have 2f+1 Vote-Yes, aggregate σ_2 from Stage2Shares and send HALT (only once)
	if yesCount >= threshold && !alreadyHalted {
		n.logger.Debug("received 2f+1 Vote-Yes, aggregating σ_2", "epoch", m.ID, "shareCount", len(stage2ShareList))
		go n.sendHaltWithAggregation(m.ID, m.Leader, decidedValue, stage2ShareList)
	} else if noCount >= threshold && !alreadyHalted {
		// If we have 2f+1 Vote-No, move to next view (Algorithm line 38-41)
		n.logger.Debug("received 2f+1 Vote-No, should move to next view", "epoch", m.ID)
		// TODO: Implement view change with σ_VN and unlocked value
		// For now, log warning that view change is not implemented
		n.logger.Warn("view change not implemented, protocol may stall", "epoch", m.ID)
	}
}

// handleHaltMsg handles HALT messages (Algorithm 5, line 18-22)
func (n *Node) handleHaltMsg(m *HALTMsg) {
	//n.logger.Debug("received HALT", "epoch", m.ID, "proposer", m.Proposer, "leader", m.Leader)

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

	// Verify: k = Election[(id, R)] (Algorithm line 20)
	// If leader election completed, check if HALT is for the elected leader
	if mvbaInst.leaderDecided && m.Leader != mvbaInst.electedLeader {
		n.logger.Warn("received HALT for wrong leader", "epoch", m.ID, "haltLeader", m.Leader, "electedLeader", mvbaInst.electedLeader)
		n.mvbaLock.Unlock()
		return
	}

	// Verify threshold signature σ_2 (Algorithm line 21)
	// VerifyThld_{(2f+1)}((⟨(id, R, k), 2⟩, H(v_k)), σ_2) = 1
	// Construct the digest that should have been signed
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

	mvbaInst.haltReceived[m.Proposer] = m
	haltCount := len(mvbaInst.haltReceived)
	threshold := 1 // Algorithm line 18: upon receiving just one HALT, verify and amplify
	haltSent := mvbaInst.haltSent

	// Amplify speeding (Algorithm line 22): multicast (Halt, id, R, Finish)
	// Upon receiving one valid HALT, also broadcast it to ensure liveness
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

		// After amplifying, proceed to decide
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

// handleCallHelpMsg handles CALLHELP messages (placeholder)
func (n *Node) handleCallHelpMsg(m *CALLHELPMsg) {
	n.logger.Debug("received CALLHELP", "epoch", m.ID, "proposer", m.Proposer)
	// TODO: Implement recovery logic
}

// handleHelpMsg handles HELP messages (placeholder)
func (n *Node) handleHelpMsg(m *HELPMsg) {
	n.logger.Debug("received HELP", "epoch", m.ID, "proposer", m.Proposer)
	// TODO: Implement recovery logic
}

// handleSMVBAPB2Val handles SMVBA PB2 VAL messages (placeholder)
func (n *Node) handleSMVBAPB2Val(m *pb.VALMsg) {
	// Calculate epoch from DataSN: DataSN = epoch*nodeNum + nodeIndex
	epoch := m.DataSN / uint64(n.nodeNum)
	pb2Inst := n.getOrCreateSMVBAPB2(epoch)
	pb2Inst.HandlePBValMsg(n.privateKey, m)
}

// handleSMVBAPB2Echo handles SMVBA PB2 ECHO messages (placeholder)
func (n *Node) handleSMVBAPB2Echo(m *pb.ECHOMsg) {
	// Calculate epoch from DataSN: DataSN = epoch*nodeNum + nodeIndex
	epoch := m.DataSN / uint64(n.nodeNum)
	pb2Inst := n.getOrCreateSMVBAPB2(epoch)
	pb2Inst.HandlePBEchoMsg(m)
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
		Stage2Share:   stage2Share, // Threshold signature share for stage 2
		SigmaPN:       nil,
		UnlockedShare: nil,
	}

	if err := n.broadcastVoteMsg(&voteMsg); err != nil {
		n.logger.Error("failed to broadcast Vote-Yes", "epoch", epoch, "error", err)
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
		// Use empty signature as fallback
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
		SigmaPN:       sigmaPN,       // Aggregated threshold signature from PreVote-No
		UnlockedShare: unlockedShare, // Threshold signature share for Unlocked message
	}

	if err := n.broadcastVoteMsg(&voteMsg); err != nil {
		n.logger.Error("failed to broadcast Vote-No", "epoch", epoch, "error", err)
	}
}

// sendHaltWithAggregation sends a HALT message after aggregating σ_2 from Stage2Shares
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
	// Create the digest for stage 2: H(V) bound to stage=2
	var sigma2 []byte
	if len(stage2Shares) > 0 {
		// Construct the message to be signed: (epoch, view, leader, 2, H(v))
		// This follows the typical pattern for stage-based threshold signatures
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
		// AssembleIntactTSPartial(partialSigs, pubPoly, data, threshold, n)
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
		Sigma2:   sigma2, // Aggregated σ_2 from 2f+1 Vote-Yes Stage2Shares
	}

	if err := n.broadcastHaltMsg(&haltMsg); err != nil {
		n.logger.Error("failed to broadcast HALT", "epoch", epoch, "error", err)
	}
}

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
