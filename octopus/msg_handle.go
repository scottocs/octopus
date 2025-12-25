package octopus

import (
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
)

func (n *Node) HandleMsgLoop() {
	msgCh := n.trans.MsgChan()
	cbcDataCh := n.cbc.ReturnDataChan()
	abaDecideCh := n.aba.ReturnDecisionChan()

	for {
		select {
		case msgWithSig, ok := <-msgCh:
			if !ok {
				return
			}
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
						if _, ok := n.pendingBlocks[block.BlockHeight_k]; !ok {
							n.pendingBlocks[block.BlockHeight_k] = make(map[uint64]*Block)
						}
						n.pendingBlocks[block.BlockHeight_k][block.BlockHeight_i] = block
						return true
					}
					handle = func() { go n.cbc.HandleCBCValMsg(n.privateKey, &m) }
				}
			case CBCEchoTag:
				if m, ok := msgWithSig.Msg.(cbc.ECHOMsg); ok {
					signer = m.Sender
					onVerifyFail = func() {
						n.logger.Error("fail to verify the ECHOmsg's signature", "instanceID", m.Cbcname,
							"sender", m.Sender)
					}
					handle = func() { go n.cbc.HandleCBCEchoMsg(n.privateKey, &m) }
				}
			case CBCFinalTag:
				if m, ok := msgWithSig.Msg.(cbc.FINALMsg); ok {
					signer = m.Sender
					onVerifyFail = func() {
						n.logger.Error("fail to verify the READYmsg's signature", "instanceID", m.Cbcname,
							"sender", m.Sender)
					}
					handle = func() { go n.cbc.HandleCBCFinalMsg(&m) }
				}
			case ABA_BVALTag:
				if m, ok := msgWithSig.Msg.(aba.BVALMsg); ok {
					signer = m.Sender
					onVerifyFail = func() {
						n.logger.Error("fail to verify the BVALMsg's signature", "instanceID", m.Abaname,
							"sender", m.Sender)
					}
					handle = func() { go n.aba.HandleBVALMsg(&m) }
				}
			case ABA_AUXTag:
				if m, ok := msgWithSig.Msg.(aba.AUXMsg); ok {
					signer = m.Sender
					onVerifyFail = func() {
						n.logger.Error("fail to verify the AUXMsg's signature", "instanceID", m.Abaname,
							"sender", m.Sender)
					}
					handle = func() { go n.aba.HandleAUXMsg(&m) }
				}
			case ABA_CONFTag:
				if m, ok := msgWithSig.Msg.(aba.CONFMsg); ok {
					signer = m.Sender
					onVerifyFail = func() {
						n.logger.Error("fail to verify the CONFMsg's signature", "instanceID", m.Abaname,
							"sender", m.Sender)
					}
					handle = func() { go n.aba.HandleCONFMsg(&m) }
				}
			case ABA_COINSHARETag:
				if m, ok := msgWithSig.Msg.(aba.COINSHAREMsg); ok {
					signer = m.Sender
					onVerifyFail = func() {
						n.logger.Error("fail to verify the COINSHAREMsg's signature", "instanceID", m.Abaname,
							"sender", m.Sender)
					}
					handle = func() { go n.aba.HandleCOINShare(&m) }
				}
			case ABA_DECIDETag:
				if m, ok := msgWithSig.Msg.(aba.DECIDEMsg); ok {
					signer = m.Sender
					onVerifyFail = func() {
						n.logger.Error("fail to verify the DECIDEMsg's signature", "instanceID", m.Abaname,
							"sender", m.Sender)
					}
					handle = func() { go n.aba.HandleDECIDE(&m) }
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
		case data, ok := <-cbcDataCh:
			if !ok {
				return
			}
			n.onCBCDelivered(data)
		case decision, ok := <-abaDecideCh:
			if !ok {
				return
			}
			n.onABADecided(decision)
		}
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
	if _, ok := n.pendingBlocks[block.BlockHeight_k]; !ok {
		n.pendingBlocks[block.BlockHeight_k] = make(map[uint64]*Block)
	}
	n.pendingBlocks[block.BlockHeight_k][block.BlockHeight_i] = block
	if n.isAllRQCReceived(block.BlockHeight_k) {
		// start ABA for this block height
		start := uint64(n.nodeNum) * block.BlockHeight_k
		end := start + uint64(n.nodeNum) - 1
		n.aba.Propose(start, end, true)
	}
}

func (n *Node) isAllRQCReceived(blockHeight uint64) bool {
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
		return
	}

	blockMap, ok := n.pendingBlocks[blockHeight_k]
	if !ok || blockMap == nil {
		n.logger.Warn("ABA decided with no pending blocks", "height", blockHeight_k)
		return
	}

	for idx := blockHeight_i_start; ; idx++ {
		block, ok := blockMap[idx]
		if !ok || block == nil {
			n.logger.Warn("ABA decided missing block", "height", blockHeight_k, "index", idx)
		} else {
			block.BlockStatus = ResolvedRQC

			// add to ledger, creating bucket lazily
			if _, ok := n.ledger.blocks[blockHeight_k]; !ok {
				n.ledger.blocks[blockHeight_k] = make(map[uint64]*Block)
				n.ledger.blockStatus[blockHeight_k] = make(map[uint64]uint8)
			}

			n.ledger.blocks[blockHeight_k][idx] = block
			n.ledger.blockStatus[blockHeight_k][idx] = ResolvedRQC

			// record commit metrics for the resolved block
			commitAt := time.Now().UnixNano()
			latency := commitAt - block.Timestamp
			n.lock.Lock()
			n.ledger.hList[idx] = blockHeight_k
			n.evaluation = append(n.evaluation, latency)
			n.commitTime = append(n.commitTime, commitAt)
			n.lock.Unlock()

			// Update global ledger height and sliding window when all proposers at this height are done
			if idx == uint64(n.nodeNum)-1 {
				n.lock.Lock()
				n.ledger.h = blockHeight_k + 1
				// Sliding window: allow broadcasting up to ledger.h + producerSpace - 1
				windowLimit := n.ledger.h + n.producerSpace - 1
				if windowLimit > n.roundNumber {
					windowLimit = n.roundNumber
				}
				if windowLimit > n.producerBroadcastMaxHeight {
					n.producerBroadcastMaxHeight = windowLimit
					n.logger.Debug("update producerBroadcastMaxHeight to", "height", windowLimit)
				}
				n.lock.Unlock()
				// Try to notify the old-style RunLoopBlockEveryHeight if it's listening (non-blocking)
				select {
				case n.nextHeight <- n.ledger.h:
				default:
				}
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

	if len(blockMap) == 0 {
		delete(n.pendingBlocks, blockHeight_k)
	}
}
