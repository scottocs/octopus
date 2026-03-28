package aleabft

import (
	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
)

func (n *Node) HandleMsgLoop() {
	msgCh := n.Trans.MsgChan()
	for msgWithSig := range msgCh {
		if n.IsFaultyNode() {
			continue
		}

		signer, ok := n.messageSigner(msgWithSig.RpcType, msgWithSig.Msg)
		if !ok {
			continue
		}
		if !n.VerifySigED25519(signer, msgWithSig.Msg, msgWithSig.Sig) {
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
		case CBCValTag:
			if m, ok := msgWithSig.Msg.(cbc.VALMsg); ok {
				slot := m.DataSN / uint64(n.NodeNum)
				go n.getOrCreateCBCInstance(slot).HandleCBCValMsg(n.PrivateKey, &m)
			}
		case CBCEchoTag:
			if m, ok := msgWithSig.Msg.(cbc.ECHOMsg); ok {
				slot := m.DataSN / uint64(n.NodeNum)
				go n.getOrCreateCBCInstance(slot).HandleCBCEchoMsg(n.PrivateKey, &m)
			}
		case CBCFinalTag:
			if m, ok := msgWithSig.Msg.(cbc.FINALMsg); ok {
				slot := m.DataSN / uint64(n.NodeNum)
				go n.getOrCreateCBCInstance(slot).HandleCBCFinalMsg(&m)
			}
		case ABA_BVALTag:
			if m, ok := msgWithSig.Msg.(aba.BVALMsg); ok {
				go n.getOrCreateABAInstance(m.Start).HandleBVALMsg(&m)
			}
		case ABA_AUXTag:
			if m, ok := msgWithSig.Msg.(aba.AUXMsg); ok {
				go n.getOrCreateABAInstance(m.Start).HandleAUXMsg(&m)
			}
		case ABA_CONFTag:
			if m, ok := msgWithSig.Msg.(aba.CONFMsg); ok {
				go n.getOrCreateABAInstance(m.Start).HandleCONFMsg(&m)
			}
		case ABA_COINSHARETag:
			if m, ok := msgWithSig.Msg.(aba.COINSHAREMsg); ok {
				go n.getOrCreateABAInstance(m.Start).HandleCOINShare(&m)
			}
		case ABA_DECIDETag:
			if m, ok := msgWithSig.Msg.(aba.DECIDEMsg); ok {
				go n.getOrCreateABAInstance(m.Start).HandleDECIDE(&m)
			}
		case ABA_INITTag:
			if m, ok := msgWithSig.Msg.(aba.INITMsg); ok {
				go n.getOrCreateABAInstance(m.Start).HandleINITMsg(&m)
			}
		case ABA_FINISHTag:
			if m, ok := msgWithSig.Msg.(aba.FINISHMsg); ok {
				go n.getOrCreateABAInstance(m.Start).HandleFINISHMsg(&m)
			}
		default:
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
	case CBCValTag:
		if m, ok := msg.(cbc.VALMsg); ok {
			return m.Proposer, true
		}
	case CBCEchoTag:
		if m, ok := msg.(cbc.ECHOMsg); ok {
			return m.Sender, true
		}
	case CBCFinalTag:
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
	key := n.recoveryKey(msg.ProposerID, msg.Slot)
	n.recoveryLock.RLock()
	filler, ok := n.recovery[key]
	n.recoveryLock.RUnlock()
	if !ok {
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
	key := n.recoveryKey(m.ProposerID, m.Slot)
	n.recoveryLock.Lock()
	n.recovery[key] = m
	n.recoveryLock.Unlock()
	_ = n.queues.Enqueue(m.ProposerID, m.Slot, m.Value)
}
