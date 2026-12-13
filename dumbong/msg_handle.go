package dumbong

import (
	"github.com/scottocs/octopus/conn"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
)

// HandleMsgLoop is the main message handling loop
func (n *Node) HandleMsgLoop() {
	msgCh := n.Trans.MsgChan()

	for raw := range msgCh {
		messages := []conn.MsgWithSig{raw}
		if n.agreementTransport != nil {
			var err error
			messages, err = n.agreementTransport.Expand(raw)
			if err != nil {
				continue
			}
		}
		for _, msgWithSig := range messages {
			if n.IsFaulty {
				continue
			}

			// Dispatch based on message type
			var signer string
			var handle func()
			var onVerifyFail func()

			switch msgWithSig.RpcType {
			case TockOwlValueTag, TockOwlControlTag:
				if m, ok := msgWithSig.Msg.(TockOwlMsg); ok && n.tockowlMode {
					signer = m.Sender
					handle = func() { n.enqueueTockOwl(m) }
				}
			case MeasurementDoneTag:
				if m, ok := msgWithSig.Msg.(MeasurementDoneMsg); ok {
					signer = m.Sender
					handle = func() { n.handleMeasurementDone(m) }
				}
			case BroadcastProposalTag:
				if m, ok := msgWithSig.Msg.(BroadcastProposalMsg); ok {
					signer = m.Proposer
					onVerifyFail = func() {
						n.Logger.Error("fail to verify BroadcastProposal signature", "Epoch", m.Epoch, "sender", m.Proposer)
					}
					handle = func() { go n.handleBroadcastProposal(&m) }
				}
			case BroadcastVoteTag:
				if m, ok := msgWithSig.Msg.(BroadcastVoteMsg); ok {
					signer = m.Proposer
					onVerifyFail = func() {
						n.Logger.Error("fail to verify BroadcastVote signature", "Epoch", m.Epoch, "sender", m.Proposer)
					}
					handle = func() { go n.handleBroadcastVote(&m) }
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
			case PullRequestTag:
				if m, ok := msgWithSig.Msg.(PullRequestMsg); ok {
					signer = m.Sender
					onVerifyFail = func() {
						n.Logger.Error("fail to verify PullRequest signature", "Epoch", m.Epoch, "sender", m.Sender)
					}
					handle = func() { go n.handlePullRequest(&m) }
				}
			case PullResponseTag:
				if m, ok := msgWithSig.Msg.(PullResponseMsg); ok {
					signer = m.Sender
					onVerifyFail = func() {
						n.Logger.Error("fail to verify PullResponse signature", "Epoch", m.Epoch, "sender", m.Sender)
					}
					handle = func() { go n.handlePullResponse(&m) }
				}
			}

			if handle == nil {
				continue
			}

			// Verify signature
			if (msgWithSig.VerifiedSender == "" || msgWithSig.VerifiedSender != signer) && !n.VerifySigED25519(signer, msgWithSig.Msg, msgWithSig.Sig) {
				if onVerifyFail != nil {
					onVerifyFail()
				}
				continue
			}

			// Execute handler
			handle()
		}
	}
}
