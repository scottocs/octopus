package octopus

import (
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
	"github.com/scottocs/octopus/broadcast_primitive/aba"
)

func (n *Node) HandleMsgLoop() {
	msgCh := n.trans.MsgChan()
	for msgWithSig := range msgCh {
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
	}

	cbcDataCh := n.cbc.ReturnDataChan()
	for data := range cbcDataCh {
		n.onCBCDelivered(data)
	}

	abaDecideCh := n.aba.ReturnDecisionChan()
	for bit := range abaDecideCh {
		n.onABADecided(bit)
	}
}

func (n *Node) onCBCDelivered(data []byte) {

}

func (n *Node) onABADecided(bit bool) {

}
