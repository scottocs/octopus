package octopus

import "github.com/scottocs/octopus/broadcast_primitive/cbc"

func (n *Node) HandleMsgLoop() {
	msgCh := n.trans.MsgChan()
	for {
		select {
		case msgWithSig := <-msgCh:
			switch msgAsserted := msgWithSig.Msg.(type) {
			case cbc.VALMsg:
				if !n.verifySigED25519(msgAsserted.Proposer, msgWithSig.Msg, msgWithSig.Sig) {
					n.logger.Error("fail to verify the VALMsg's signature", "instanceID", msgAsserted.Cbcname,
						"sender", msgAsserted.Proposer)
					continue
				}
			}
		}
	}
}
