package aleabft

import (
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/conn"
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

			signer, ok := n.messageSigner(msgWithSig.RpcType, msgWithSig.Msg)
			if !ok {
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
			case ABA_BVALTag:
				if m, ok := msgWithSig.Msg.(aba.BVALMsg); ok {
					if inst := n.getOrCreateABAInstance(m.Start); inst != nil {
						go inst.HandleBVALMsg(&m)
					}
				}
			case ABA_AUXTag:
				if m, ok := msgWithSig.Msg.(aba.AUXMsg); ok {
					if inst := n.getOrCreateABAInstance(m.Start); inst != nil {
						go inst.HandleAUXMsg(&m)
					}
				}
			case ABA_CONFTag:
				if m, ok := msgWithSig.Msg.(aba.CONFMsg); ok {
					if inst := n.getOrCreateABAInstance(m.Start); inst != nil {
						go inst.HandleCONFMsg(&m)
					}
				}
			case ABA_COINSHARETag:
				if m, ok := msgWithSig.Msg.(aba.COINSHAREMsg); ok {
					if inst := n.getOrCreateABAInstance(m.Start); inst != nil {
						go inst.HandleCOINShare(&m)
					}
				}
			case ABA_DECIDETag:
				if m, ok := msgWithSig.Msg.(aba.DECIDEMsg); ok {
					if inst := n.getOrCreateABAInstance(m.Start); inst != nil {
						go inst.HandleDECIDE(&m)
					}
				}
			case ABA_INITTag:
				if m, ok := msgWithSig.Msg.(aba.INITMsg); ok {
					if inst := n.getOrCreateABAInstance(m.Start); inst != nil {
						go inst.HandleINITMsg(&m)
					}
				}
			case ABA_FINISHTag:
				if m, ok := msgWithSig.Msg.(aba.FINISHMsg); ok {
					if inst := n.getOrCreateABAInstance(m.Start); inst != nil {
						go inst.HandleFINISHMsg(&m)
					}
				}
			default:
			}
		}
	}
}

func (n *Node) messageSigner(rpcType uint8, msg interface{}) (string, bool) {
	switch rpcType {
	case FillGapTag:
		if m, ok := msg.(FillGapMsg); ok {
			return m.Sender, true
		}
	case FillerTag:
		if m, ok := msg.(FillerMsg); ok {
			return m.Sender, true
		}
	case VCBCValTag:
		if m, ok := msg.(cbc.VALMsg); ok {
			return m.Proposer, true
		}
	case VCBCEchoTag:
		if m, ok := msg.(cbc.ECHOMsg); ok {
			return m.Sender, true
		}
	case VCBCFinalTag:
		if m, ok := msg.(cbc.FINALMsg); ok {
			return m.Sender, true
		}
	case ABA_BVALTag:
		if m, ok := msg.(aba.BVALMsg); ok {
			return m.Sender, true
		}
	case ABA_AUXTag:
		if m, ok := msg.(aba.AUXMsg); ok {
			return m.Sender, true
		}
	case ABA_CONFTag:
		if m, ok := msg.(aba.CONFMsg); ok {
			return m.Sender, true
		}
	case ABA_COINSHARETag:
		if m, ok := msg.(aba.COINSHAREMsg); ok {
			return m.Sender, true
		}
	case ABA_DECIDETag:
		if m, ok := msg.(aba.DECIDEMsg); ok {
			return m.Sender, true
		}
	case ABA_INITTag:
		if m, ok := msg.(aba.INITMsg); ok {
			return m.Sender, true
		}
	case ABA_FINISHTag:
		if m, ok := msg.(aba.FINISHMsg); ok {
			return m.Sender, true
		}
	}
	return "", false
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
	n.recoveryLock.RUnlock()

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
	if len(m.Value) == 0 {
		return
	}
	// Upon Rule 2 (Algorithm 3, L22-24):
	// Verify FILLER message and enqueue recovered value.
	// If threshold crypto is used, verify FinalSig is valid.

	// Verify signature on the FinalSig if using threshold crypto.
	// For now, the FinalSig is from VCBC delivery which was already verified.
	// Additional validation could be added if needed.

	// The recovered value may be the only local copy of a committed block.
	var block base.Block
	if utils.Decode(m.Value, &block) != nil || block.ProposerID != m.ProposerID ||
		block.Epoch != m.Slot || block.Timestamp <= 0 || len(block.Transactions) != n.BatchSize {
		return
	}
	id := block.Epoch*uint64(n.NodeNum) + block.ProposerID
	n.stats.SetBroadcastStartTime(id, block.Timestamp)
	n.stats.SetBroadcastEndTimeIfAbsent(id, time.Now().UnixNano())

	// Enqueue the recovered value into the priority queue.
	if !n.queues.Enqueue(m.ProposerID, m.Slot, m.Value) {
		// Slot already processed or out of window; skip silently.
		return
	}
	n.rememberRecoveryProof(m.ProposerID, m.Slot, m.FinalSig)

	n.Logger.Debug("recovered slot value via FILLER", "proposer", m.ProposerID, "slot", m.Slot)
}
