package dumbong

import (
	"fmt"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/common/smvba"
	"github.com/scottocs/octopus/common/utils"
)

// ============================================================================
// SMVBA Protocol-Specific Implementation for Dumbo-NG
// ============================================================================

// PrepareWiData prepares the Wi (working vector) data for SMVBA input
// For Dumbo-NG: collects n-f blocks from broadcast process as Wi
func (n *Node) PrepareWiData(epoch uint64) ([]byte, error) {
	// Collect n-f blocks from broadcast process as Wi
	n.broadcastLock.RLock()
	epochBlocks := n.receivedBlocks[epoch]
	blockVector := make([]*Block, 0, len(epochBlocks))
	for _, block := range epochBlocks {
		blockVector = append(blockVector, block)
	}
	n.broadcastLock.RUnlock()

	// Encode Wi
	data, err := utils.Encode(blockVector)
	if err != nil {
		return nil, fmt.Errorf("failed to encode block vector Wi: %w", err)
	}

	n.Logger.Debug("prepared Wi data", "epoch", epoch, "blockCount", len(blockVector))
	return data, nil
}

// CommitBlocksFromWi decodes Wi data and commits blocks in the block vector
// For Dumbo-NG: directly commits all blocks in Wi
func (n *Node) CommitBlocksFromWi(epoch uint64, wiData []byte) {
	if len(wiData) == 0 {
		n.Logger.Warn("no Wi data to decode, cannot commit blocks", "epoch", epoch)
		return
	}

	// Decode Wi (block vector)
	var blockVector []*Block
	if err := utils.Decode(wiData, &blockVector); err != nil {
		n.Logger.Error("failed to decode Wi data", "epoch", epoch, "error", err)
		return
	}

	// Commit all blocks in Wi
	for _, block := range blockVector {
		n.commitBlock(epoch, block)
	}

	n.Logger.Debug("committed blocks from Wi", "epoch", epoch, "blockCount", len(blockVector))
}

// HandleSMVBAPB1Val handles SMVBA PB1 VAL messages (called from msg_handle.go)
func (n *Node) HandleSMVBAPB1Val(m *pb.VALMsg) {
	// Extract epoch and view from pbname
	epoch, view, err := smvba.ExtractEpochViewFromPBName(m.Pbname)
	if err != nil {
		n.Logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb1Inst := n.getOrCreateSMVBAPB1(epoch, view)
	pb1Inst.HandlePBValMsg(n.PrivateKey, m)
}

// HandleSMVBAPB1Echo handles SMVBA PB1 ECHO messages (called from msg_handle.go)
func (n *Node) HandleSMVBAPB1Echo(m *pb.ECHOMsg) {
	// Extract epoch and view from pbname
	epoch, view, err := smvba.ExtractEpochViewFromPBName(m.Pbname)
	if err != nil {
		n.Logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb1Inst := n.getOrCreateSMVBAPB1(epoch, view)
	pb1Inst.HandlePBEchoMsg(m)
}

// HandleSMVBAPB2Val handles SMVBA PB2 VAL messages (called from msg_handle.go)
func (n *Node) HandleSMVBAPB2Val(m *pb.VALMsg) {
	// Extract epoch and view from pbname
	epoch, view, err := smvba.ExtractEpochViewFromPBName(m.Pbname)
	if err != nil {
		n.Logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb2Inst := n.getOrCreateSMVBAPB2(epoch, view)
	pb2Inst.HandlePBValMsg(n.PrivateKey, m)
}

// HandleSMVBAPB2Echo handles SMVBA PB2 ECHO messages (called from msg_handle.go)
func (n *Node) HandleSMVBAPB2Echo(m *pb.ECHOMsg) {
	// Extract epoch and view from pbname
	epoch, view, err := smvba.ExtractEpochViewFromPBName(m.Pbname)
	if err != nil {
		n.Logger.Error("failed to extract epoch and view from PB name", "pbname", m.Pbname, "error", err)
		return
	}
	pb2Inst := n.getOrCreateSMVBAPB2(epoch, view)
	pb2Inst.HandlePBEchoMsg(m)
}

// HandleLEShareMsg handles leader election SHARE messages (called from msg_handle.go)
func (n *Node) HandleLEShareMsg(m *le.SHAREMsg) {
	// Extract epoch and view from LE name
	epoch, view, err := smvba.ExtractEpochViewFromLEName(m.Lename)
	if err != nil {
		n.Logger.Error("failed to extract epoch and view from LE name", "lename", m.Lename, "error", err)
		return
	}

	leInst := n.getOrCreateSMVBALE(epoch, view)
	if err := leInst.HandleShareMsg(m); err != nil {
		n.Logger.Error("failed to handle LE SHARE", "epoch", epoch, "view", view, "sender", m.Sender, "error", err)
	}
}

// ============================================================================
// SMVBA Initialization and Common Logic Delegation
// ============================================================================

// startSMVBA initiates the SMVBA protocol for an epoch
// This delegates to the common SMVBA manager
func (n *Node) startSMVBA(epoch uint64) {
	manager := n.getSMVBAManager()
	manager.StartSMVBA(epoch)
}

// getSMVBAManager returns the SMVBA manager with proper context
func (n *Node) getSMVBAManager() *smvba.SMVBAManager {
	ctx := &smvba.SMVBAContext{
		NodeName:     n.Name,
		NodeIndex:    n.Index,
		NodeNum:      n.NodeNum,
		QuorumNum:    n.QuorumNum,
		ClusterName:  n.ClusterName,
		ClusterIndex: n.ClusterIndex,
		PrivateKey:   n.PrivateKey,
		TsPrivateKey: n.TsPrivateKey,
		TsPublicKey:  n.TsPublicKey,
		NextEpoch:    n.nextEpoch,
		GetOrCreateMVBAInstance: func(epoch uint64) interface{} {
			return n.getOrCreateMVBAInstance(epoch)
		},
		GetOrCreateSMVBAPB1: n.getOrCreateSMVBAPB1,
		GetOrCreateSMVBAPB2: n.getOrCreateSMVBAPB2,
		GetOrCreateSMVBALE:  n.getOrCreateSMVBALE,
		BroadcastFinishMsg: func(msg interface{}) error {
			return n.broadcastFinishMsg(msg.(*smvba.FINISHMsg))
		},
		BroadcastDoneMsg: func(msg interface{}) error {
			return n.broadcastDoneMsg(msg.(*smvba.DONEMsg))
		},
		BroadcastPreVoteMsg: func(msg interface{}) error {
			return n.broadcastPreVoteMsg(msg.(*smvba.PREVOTEMsg))
		},
		BroadcastVoteMsg: func(msg interface{}) error {
			return n.broadcastVoteMsg(msg.(*smvba.VOTEMsg))
		},
		BroadcastHaltMsg: func(msg interface{}) error {
			return n.broadcastHaltMsg(msg.(*smvba.HALTMsg))
		},
		CommitBlock: func(epoch uint64, block interface{}) {
			n.commitBlock(epoch, block.(*Block))
		},
		Logger:   n.Logger,
		MVBALock: &n.mvbaLock,
	}
	return smvba.NewSMVBAManager(n, ctx)
}

// ============================================================================
// Message Handlers - Delegate to Common SMVBA Manager
// ============================================================================

// handleFinishMsg handles incoming FINISH messages
func (n *Node) handleFinishMsg(m *FINISHMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandleFinishMsg(m, mvbaInst)
}

// handleDoneMsg handles incoming DONE messages
func (n *Node) handleDoneMsg(m *DONEMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandleDoneMsg(m, mvbaInst)
}

// handlePreVoteMsg handles PREVOTE messages
func (n *Node) handlePreVoteMsg(m *PREVOTEMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandlePreVoteMsg(m, mvbaInst)
}

// handleVoteMsg handles VOTE messages
func (n *Node) handleVoteMsg(m *VOTEMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandleVoteMsg(m, mvbaInst)
}

// handleHaltMsg handles HALT messages
func (n *Node) handleHaltMsg(m *HALTMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandleHaltMsg(m, mvbaInst)
}
