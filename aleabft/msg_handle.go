package aleabft

import (
	"time"

	"octopus/broadcast_primitive/aba"
	"octopus/broadcast_primitive/cbc"
	"octopus/common/base"
	"octopus/common/utils"
	"octopus/conn"
)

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
			if n.IsFaultyNode() {
				continue
			}

			signer, round, ok := n.messageSigner(msgWithSig.RpcType, msgWithSig.Msg)
			if !ok {
				continue
			}
			if _, member := n.ClusterIndex[signer]; !member {
				continue
			}
			if (msgWithSig.VerifiedSender == "" || msgWithSig.VerifiedSender != signer) && !n.VerifySigED25519(signer, msgWithSig.Msg, msgWithSig.Sig) {
				continue
			}

			switch msgWithSig.RpcType {
			case FillGapTag:
				if m, ok := msgWithSig.Msg.(FillGapMsg); ok {
					go n.onFillGap(m)
				}
			case FillerTag:
				if m, ok := msgWithSig.Msg.(FillerMsg); ok {
					go n.onFiller(m)
				}
			case VCBCValTag:
				if m, ok := msgWithSig.Msg.(cbc.VALMsg); ok {
					slot := m.DataSN / uint64(n.NodeNum)
					pid := m.DataSN % uint64(n.NodeNum)
					if slot >= n.roundNumber || n.ClusterName[pid] != m.Proposer || slot < n.queues.HeadSlot(pid) {
						continue
					}
					n.timing.start(m.DataSN, time.Now())
					go n.getOrCreateVCBCInstance(slot).HandleCBCValMsg(n.PrivateKey, &m)
				}
			case VCBCEchoTag:
				if m, ok := msgWithSig.Msg.(cbc.ECHOMsg); ok {
					slot := m.DataSN / uint64(n.NodeNum)
					go n.getOrCreateVCBCInstance(slot).HandleCBCEchoMsg(n.PrivateKey, &m)
				}
			case VCBCFinalTag:
				if m, ok := msgWithSig.Msg.(cbc.FINALMsg); ok {
					slot := m.DataSN / uint64(n.NodeNum)
					go n.getOrCreateVCBCInstance(slot).HandleCBCFinalMsg(n.PrivateKey, &m)
				}
			default:
				select {
				case n.abaInbox <- agreementMessage{round, msgWithSig.Msg}:
				case <-n.stopCh:
				}
			}
		}
	}
}

func (n *Node) messageSigner(rpcType uint8, msg interface{}) (string, uint64, bool) {
	switch rpcType {
	case FillGapTag:
		if m, ok := msg.(FillGapMsg); ok {
			return m.Sender, 0, true
		}
	case FillerTag:
		if m, ok := msg.(FillerMsg); ok {
			return m.Sender, 0, true
		}
	case VCBCValTag:
		if m, ok := msg.(cbc.VALMsg); ok {
			return m.Proposer, 0, true
		}
	case VCBCEchoTag:
		if m, ok := msg.(cbc.ECHOMsg); ok {
			return m.Sender, 0, true
		}
	case VCBCFinalTag:
		if m, ok := msg.(cbc.FINALMsg); ok {
			return m.Sender, 0, true
		}
	case ABA_INITTag:
		if m, ok := msg.(aba.INITMsg); ok {
			return n.abaSigner(m.Sender, m.Abaname, m.Start, m.End)
		}
	case ABA_FINISHTag:
		if m, ok := msg.(aba.FINISHMsg); ok {
			return n.abaSigner(m.Sender, m.Abaname, m.Start, m.End)
		}
	case ABA_BVALTag:
		if m, ok := msg.(aba.BVALMsg); ok {
			return n.abaSigner(m.Sender, m.Abaname, m.Start, m.End)
		}
	case ABA_AUXTag:
		if m, ok := msg.(aba.AUXMsg); ok {
			return n.abaSigner(m.Sender, m.Abaname, m.Start, m.End)
		}
	case ABA_CONFTag:
		if m, ok := msg.(aba.CONFMsg); ok && len(m.Values) > 0 && len(m.Values) <= 2 {
			return n.abaSigner(m.Sender, m.Abaname, m.Start, m.End)
		}
	case ABA_COINSHARETag:
		if m, ok := msg.(aba.COINSHAREMsg); ok {
			return n.abaSigner(m.Sender, m.Abaname, m.Start, m.End)
		}
	}
	// An isolated DECIDE is not a FINISH quorum.
	return "", 0, false
}

func (n *Node) abaSigner(sender, name string, start, end uint64) (string, uint64, bool) {
	return sender, start, start == end && start < n.agreementRoundCount() && name == abaName(start, sender)
}

func (n *Node) onFillGap(msg FillGapMsg) {
	// Upon Rule 1 (Algorithm 3, L17-21):
	// Check if local queue head >= requested slot (condition: Q.head >= s).
	// If yes, return the VCBC value for that slot via Filler.
	// Since we assume all requests are non-overlapping, return single block.

	headSlot := n.queues.HeadSlot(msg.ProposerID)
	if headSlot < msg.Slot {
		// Local queue head is behind request; cannot satisfy FILL-GAP.
		return
	}

	key := n.recoveryKey(msg.ProposerID, msg.Slot)
	n.recoveryLock.RLock()
	filler, ok := n.recovery[key]
	floor := n.recoveryFloor[msg.ProposerID]
	n.recoveryLock.RUnlock()

	if !ok && msg.Slot < floor {
		filler, ok = n.loadArchivedRecovery(msg.ProposerID, msg.Slot)
	}
	if !ok {
		return
	}
	if len(filler.Value) == 0 && headSlot == msg.Slot {
		value, slot, present := n.queues.PeekHead(msg.ProposerID)
		if present && slot == msg.Slot {
			filler.Value = value
		}
	}
	if len(filler.Value) == 0 {
		return
	}
	if filler.Sender == "" {
		filler.Sender = n.Name
	}
	if msg.Sender == "" || msg.Sender == n.Name {
		return
	}
	if err := n.sendFiller(msg.Sender, filler); err != nil {
		n.Logger.Debug("failed to send filler", "target", msg.Sender, "error", err)
	}
}

func (n *Node) onFiller(m FillerMsg) {
	proposer, known := n.ClusterName[m.ProposerID]
	if !known || m.Slot >= n.roundNumber || len(m.Value) == 0 {
		return
	}
	if slot, present := n.queues.HeadStatus(m.ProposerID); slot != m.Slot || present {
		return
	}
	var block base.Block
	if proposalCodec.Decode(m.Value, &block) != nil || block.Proposer != proposer || block.ProposerID != m.ProposerID ||
		block.Epoch != m.Slot || block.Timestamp <= 0 || len(block.Transactions) != n.BatchSize {
		return
	}
	id := m.Slot*uint64(n.NodeNum) + m.ProposerID
	vcbc := n.getOrCreateVCBCInstance(m.Slot)
	if err := vcbc.VerifyCertificate(proposer, id, utils.GenMsgHashSum(m.Value), m.FinalSig); err != nil {
		return
	}
	n.enqueueBlock(&block, m.Value, m.FinalSig)
}
