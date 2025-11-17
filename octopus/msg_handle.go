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
			switch msgAsserted := msgWithSig.Msg.(type) {
			case cbc.VALMsg:
				if !n.verifySigED25519(msgAsserted.Proposer, msgWithSig.Msg, msgWithSig.Sig) {
					n.logger.Error("fail to verify the VALMsg's signature", "instanceID", msgAsserted.Cbcname,
						"sender", msgAsserted.Proposer)
					continue
				}
				block := &Block{}
				if err := decode(msgAsserted.Data, block); err != nil {
					n.logger.Error("failed to decode block from VALMsg data", "error", err)
					continue
				}
				if _, ok := n.pendingBlocks[block.BlockHeight_k]; !ok {
					n.pendingBlocks[block.BlockHeight_k] = make(map[uint64]*Block)
				}
				n.pendingBlocks[block.BlockHeight_k][block.BlockHeight_i] = block

				go n.cbc.HandleCBCValMsg(n.privateKey, &msgAsserted)
			case cbc.ECHOMsg:
				if !n.verifySigED25519(msgAsserted.Sender, msgWithSig.Msg, msgWithSig.Sig) {
					n.logger.Error("fail to verify the ECHOmsg's signature", "instanceID", msgAsserted.Cbcname,
						"sender", msgAsserted.Sender)
					continue
				}

				go n.cbc.HandleCBCEchoMsg(n.privateKey, &msgAsserted)
			case cbc.FINALMsg:
				if !n.verifySigED25519(msgAsserted.Sender, msgWithSig.Msg, msgWithSig.Sig) {
					n.logger.Error("fail to verify the READYmsg's signature", "instanceID", msgAsserted.Cbcname,
						"sender", msgAsserted.Sender)
					continue
				}
				go n.cbc.HandleCBCFinalMsg(&msgAsserted)
			case aba.BVALMsg:
				if !n.verifySigED25519(msgAsserted.Sender, msgWithSig.Msg, msgWithSig.Sig) {
					n.logger.Error("fail to verify the BVALMsg's signature", "instanceID", msgAsserted.Abaname,
						"sender", msgAsserted.Sender)
					continue
				}
				go n.aba.HandleBVALMsg(&msgAsserted)
			case aba.AUXMsg:
				if !n.verifySigED25519(msgAsserted.Sender, msgWithSig.Msg, msgWithSig.Sig) {
					n.logger.Error("fail to verify the AUXMsg's signature", "instanceID", msgAsserted.Abaname,
						"sender", msgAsserted.Sender)
					continue
				}
				go n.aba.HandleAUXMsg(&msgAsserted)
			case aba.CONFMsg:
				if !n.verifySigED25519(msgAsserted.Sender, msgWithSig.Msg, msgWithSig.Sig) {
					n.logger.Error("fail to verify the CONFMsg's signature", "instanceID", msgAsserted.Abaname,
						"sender", msgAsserted.Sender)
					continue
				}
				go n.aba.HandleCONFMsg(&msgAsserted)
			case aba.COINSHAREMsg:
				if !n.verifySigED25519(msgAsserted.Sender, msgWithSig.Msg, msgWithSig.Sig) {
					n.logger.Error("fail to verify the COINSHAREMsg's signature", "instanceID", msgAsserted.Abaname,
						"sender", msgAsserted.Sender)
					continue
				}
				go n.aba.HandleCOINShare(&msgAsserted)
			case aba.DECIDEMsg:
				if !n.verifySigED25519(msgAsserted.Sender, msgWithSig.Msg, msgWithSig.Sig) {
					n.logger.Error("fail to verify the DECIDEMsg's signature", "instanceID", msgAsserted.Abaname,
						"sender", msgAsserted.Sender)
					continue
				}
				go n.aba.HandleDECIDE(&msgAsserted)
			}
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
			n.ledger.hList[idx] = blockHeight_k

			// record commit metrics for the resolved block
			commitAt := time.Now().UnixNano()
			latency := commitAt - block.Timestamp
			n.lock.Lock()
			n.evaluation = append(n.evaluation, latency)
			n.commitTime = append(n.commitTime, commitAt)
			n.lock.Unlock()

			if idx == uint64(n.nodeNum)-1 {
				n.ledger.h = blockHeight_k + 1
				n.nextHeight <- n.ledger.h
				n.lock.Lock()
				n.producerBroadcastMaxHeight = n.ledger.h + n.producerSpace - 1
				newMax := n.producerBroadcastMaxHeight
				n.lock.Unlock()
				n.logger.Debug("update producerBroadcastMaxHeight to", "height", newMax)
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
