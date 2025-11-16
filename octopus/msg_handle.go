package octopus

import (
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
	for _, block := range n.pendingBlocks[blockHeight] {
		if block.BlockStatus == Unknown {
			return false
		}
	}
	return true
}

func (n *Node) onABADecided(decision aba.Decision) {
	blockHeight_k := decision.Start / uint64(n.nodeNum)
	blockHeight_i_start := decision.Start % uint64(n.nodeNum)
	blockHeight_i_end := decision.End % uint64(n.nodeNum)

	if decision.Value {
		for i := blockHeight_i_start; i < blockHeight_i_end; i++ {
			n.pendingBlocks[blockHeight_k][uint64(i)].BlockStatus = ResolvedRQC

			// add to ledger
			n.ledger.blocks[blockHeight_k][uint64(i)] = n.pendingBlocks[blockHeight_k][uint64(i)]
			n.ledger.blockStatus[blockHeight_k][uint64(i)] = ResolvedRQC
			if i == uint64(n.nodeNum)-1 {
				n.ledger.h = blockHeight_k + 1
				n.nextHeight <- n.ledger.h
			}

			// remove from pendingBlocks
			delete(n.pendingBlocks[blockHeight_k], uint64(i))
			delete(n.blockSend[blockHeight_k], uint64(i))
		}
	}
}
