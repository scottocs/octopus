package sdumbo

import (
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/common/utils"
)

// HandleMsgLoop is the main message handling loop
func (n *Node) HandleMsgLoop() {
	msgCh := n.Trans.MsgChan()

	for msgWithSig := range msgCh {
		if n.IsFaulty {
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
					n.Logger.Error("fail to verify PB VAL signature", "epoch", m.DataSN, "sender", m.Proposer)
				}
				handle = func() { go n.handlePBVal(&m) }
			}
		case PBECHOTag:
			if m, ok := msgWithSig.Msg.(pb.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify PB ECHO signature", "epoch", m.DataSN, "sender", m.Sender)
				}
				handle = func() { go n.handlePBEcho(&m) }
			}
		case FINALTAG:
			if m, ok := msgWithSig.Msg.(FINALMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify FINAL signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleFinalMsg(&m) }
			}
		case SMVBA_PB1_VALTag:
			if m, ok := msgWithSig.Msg.(pb.VALMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify SMVBA PB1 VAL signature", "epoch", m.DataSN, "sender", m.Proposer)
				}
				handle = func() { go n.HandleSMVBAPB1Val(&m) }
			}
		case SMVBA_PB1_ECHOTag:
			if m, ok := msgWithSig.Msg.(pb.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify SMVBA PB1 ECHO signature", "epoch", m.DataSN, "sender", m.Sender)
				}
				handle = func() { go n.HandleSMVBAPB1Echo(&m) }
			}
		case SMVBA_PB2_VALTag:
			if m, ok := msgWithSig.Msg.(pb.VALMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify SMVBA PB2 VAL signature", "epoch", m.DataSN, "sender", m.Proposer)
				}
				handle = func() { go n.HandleSMVBAPB2Val(&m) }
			}
		case SMVBA_PB2_ECHOTag:
			if m, ok := msgWithSig.Msg.(pb.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify SMVBA PB2 ECHO signature", "epoch", m.DataSN, "sender", m.Sender)
				}
				handle = func() { go n.HandleSMVBAPB2Echo(&m) }
			}
		case SMVBA_FINISHTag:
			if m, ok := msgWithSig.Msg.(FINISHMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify FINISH signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleFinishMsg(&m) }
			}
		case SMVBA_LE_SHARETag:
			if m, ok := msgWithSig.Msg.(le.SHAREMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify LE SHARE signature", "lename", m.Lename, "sender", m.Sender)
				}
				handle = func() { go n.HandleLEShareMsg(&m) }
			}
		case SMVBA_DONETag:
			if m, ok := msgWithSig.Msg.(DONEMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify DONE signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleDoneMsg(&m) }
			}
		case SMVBA_PREVOTETag:
			if m, ok := msgWithSig.Msg.(PREVOTEMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify PREVOTE signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handlePreVoteMsg(&m) }
			}
		case SMVBA_VOTETag:
			if m, ok := msgWithSig.Msg.(VOTEMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify VOTE signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleVoteMsg(&m) }
			}
		case SMVBA_HALTTag:
			if m, ok := msgWithSig.Msg.(HALTMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify HALT signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleHaltMsg(&m) }
			}
		case CALLHELPTag:
			if m, ok := msgWithSig.Msg.(CALLHELPMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify CALLHELP signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleCallHelpMsg(&m) }
			}
		case HELPTag:
			if m, ok := msgWithSig.Msg.(HELPMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify HELP signature", "epoch", m.ID, "sender", m.Proposer)
				}
				handle = func() { go n.handleHelpMsg(&m) }
			}
		}

		if handle == nil {
			continue
		}

		// Verify signature
		if !n.VerifySigED25519(signer, msgWithSig.Msg, msgWithSig.Sig) {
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
	epoch := m.DataSN / uint64(n.NodeNum)
	pbInst := n.getOrCreatePBInstance(epoch)
	pbInst.HandlePBValMsg(n.PrivateKey, m)
}

// handlePBEcho handles incoming PB ECHO messages during broadcast phase
func (n *Node) handlePBEcho(m *pb.ECHOMsg) {
	// Calculate epoch from DataSN: DataSN = epoch*nodeNum + nodeIndex
	epoch := m.DataSN / uint64(n.NodeNum)
	pbInst := n.getOrCreatePBInstance(epoch)
	pbInst.HandlePBEchoMsg(m)
}

// handleFinalMsg handles incoming FINAL messages
func (n *Node) handleFinalMsg(m *FINALMsg) {
	//n.Logger.Debug("received FINAL", "epoch", m.ID, "proposer", m.Proposer)

	// Record broadcast end time
	dataSN := m.ID*uint64(n.NodeNum) + n.ClusterIndex[m.Proposer]
	n.Lock.Lock()
	n.stats.BroadcastEndTimes[dataSN] = time.Now().UnixNano()
	n.Lock.Unlock()

	mvbaInst := n.getOrCreateMVBAInstance(m.ID)

	n.mvbaLock.Lock()
	// Store the complete FINAL message with lock proof
	mvbaInst.pb1LockReceived[m.Proposer] = m
	receivedCount := len(mvbaInst.pb1LockReceived)
	alreadyStarted := mvbaInst.Status != MVBAStatusInit

	// When we have n-f FINAL messages, start SMVBA (only once)
	if receivedCount >= n.QuorumNum && !alreadyStarted {
		n.Logger.Debug("received n-f FINAL messages, starting SMVBA", "epoch", m.ID)
		// Record agreement start time for all blocks in this epoch
		agreementStartTime := time.Now().UnixNano()
		n.Lock.Lock()
		for i := 0; i < n.NodeNum; i++ {
			dataSN := m.ID*uint64(n.NodeNum) + uint64(i)
			n.stats.AgreementStartTimes[dataSN] = agreementStartTime
		}
		n.Lock.Unlock()
		n.mvbaLock.Unlock()
		go n.startSMVBA(m.ID)
		return
	}
	n.mvbaLock.Unlock()
}

// onPBValueReceived is called when a PB value output is received
func (n *Node) onPBValueReceived(epoch uint64, proposer string, data []byte) {
	// Decode and store the received block
	var block Block
	if err := utils.Decode(data, &block); err != nil {
		n.Logger.Error("failed to decode block from PB value", "epoch", epoch, "proposer", proposer, "error", err)
		return
	}

	// Record broadcast start time using block's timestamp
	dataSN := epoch*uint64(n.NodeNum) + n.ClusterIndex[proposer]
	n.Lock.Lock()
	n.stats.BroadcastStartTimes[dataSN] = block.Timestamp
	n.Lock.Unlock()

	// Store the block as received
	n.receiveBlock(epoch, &block)

	// Get or create MVBA instance (this function has its own lock)
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	// Now acquire lock to update the instance
	n.mvbaLock.Lock()
	mvbaInst.PB1ValueReceived[proposer] = true
	//receivedCount := len(mvbaInst.PB1ValueReceived)
	n.mvbaLock.Unlock()

	// // Check if we have n-f values
	// if receivedCount >= n.QuorumNum {
	// 	n.Logger.Debug("received n-f PB values, ready for SMVBA", "epoch", epoch)
	// }
}

// onPBLockReceived is called when a PB lock output is received (moved from msg_handle.go)
func (n *Node) onPBLockReceived(epoch uint64, proposer string, hash []byte, sig []byte) {
	// Send FINAL message
	finalMsg := FINALMsg{
		Proposer: proposer,
		ID:       epoch,
		H_i:      hash,
		Sigma_i:  sig,
	}

	if err := n.broadcastFinalMsg(&finalMsg); err != nil {
		n.Logger.Error("failed to broadcast FINAL", "epoch", epoch, "error", err)
	}

	//n.Logger.Debug("broadcasted FINAL message", "epoch", epoch, "proposer", proposer)
}

// handleCallHelpMsg handles CALLHELP messages (placeholder)
func (n *Node) handleCallHelpMsg(m *CALLHELPMsg) {
	n.Logger.Debug("received CALLHELP", "epoch", m.ID, "proposer", m.Proposer)
	// TODO: Implement recovery logic
}

// handleHelpMsg handles HELP messages (placeholder)
func (n *Node) handleHelpMsg(m *HELPMsg) {
	n.Logger.Debug("received HELP", "epoch", m.ID, "proposer", m.Proposer)
	// TODO: Implement recovery logic
}
