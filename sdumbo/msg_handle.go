package sdumbo

import (
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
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
				handle = func() { go n.handleSMVBAPB1Val(&m) }
			}
		case SMVBA_PB1_ECHOTag:
			if m, ok := msgWithSig.Msg.(pb.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify SMVBA PB1 ECHO signature", "epoch", m.DataSN, "sender", m.Sender)
				}
				handle = func() { go n.handleSMVBAPB1Echo(&m) }
			}
		case SMVBA_PB2_VALTag:
			if m, ok := msgWithSig.Msg.(pb.VALMsg); ok {
				signer = m.Proposer
				onVerifyFail = func() {
					n.Logger.Error("fail to verify SMVBA PB2 VAL signature", "epoch", m.DataSN, "sender", m.Proposer)
				}
				handle = func() { go n.handleSMVBAPB2Val(&m) }
			}
		case SMVBA_PB2_ECHOTag:
			if m, ok := msgWithSig.Msg.(pb.ECHOMsg); ok {
				signer = m.Sender
				onVerifyFail = func() {
					n.Logger.Error("fail to verify SMVBA PB2 ECHO signature", "epoch", m.DataSN, "sender", m.Sender)
				}
				handle = func() { go n.handleSMVBAPB2Echo(&m) }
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
				handle = func() { go n.handleLEShareMsg(&m) }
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
	if receivedCount >= n.QuorumNum {
		// Mark status as PB1 immediately to prevent duplicate starts
		mvbaInst.status = MVBAStatusPB1
		n.Logger.Debug("received n-f FINAL messages, starting SMVBA", "epoch", m.ID)
		n.mvbaLock.Unlock()
		go n.startSMVBA(m.ID)
		return
	}
	n.mvbaLock.Unlock()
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

// commitBlock commits a block to the ledger
func (n *Node) commitBlock(epoch uint64, block *Block) {
	n.Lock.Lock()
	defer n.Lock.Unlock()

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

	n.Logger.Debug("committed block", "epoch", epoch, "proposer", block.Proposer, "proposerID", proposerID)
}

// receiveBlock marks a block as received (via PB)
func (n *Node) receiveBlock(epoch uint64, block *Block) {
	n.Lock.Lock()
	defer n.Lock.Unlock()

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
		//n.Logger.Debug("received block", "epoch", epoch, "proposer", block.Proposer, "proposerID", proposerID)
	}
}

// allProposersHaveCommitted checks if all n proposers have committed blocks for the given epoch
func (n *Node) allProposersHaveCommitted(epoch uint64) bool {
	if _, exists := n.ledger.blockStatus[epoch]; !exists {
		return false
	}

	committedCount := 0
	for proposerID := uint64(0); proposerID < uint64(n.NodeNum); proposerID++ {
		if status, exists := n.ledger.blockStatus[epoch][proposerID]; exists && status == BlockStatusCommitted {
			committedCount++
		}
	}

	return committedCount == n.NodeNum
}
