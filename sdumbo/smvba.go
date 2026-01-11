package sdumbo

import (
	"fmt"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/common/smvba"
	"github.com/scottocs/octopus/common/utils"
)

// ============================================================================
// SMVBA Protocol-Specific Implementation for sDumbo
// ============================================================================

// PrepareWiData prepares the Wi (working vector) data for SMVBA input
// For sDumbo: collects n-f locks from FINAL messages as Wi
func (n *Node) PrepareWiData(epoch uint64) ([]byte, error) {
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	n.mvbaLock.RLock()
	// Collect n-f locks from FINAL messages to build Wi
	lockVector := make([]*FINALMsg, 0, len(mvbaInst.pb1LockReceived))
	for _, finalMsg := range mvbaInst.pb1LockReceived {
		lockVector = append(lockVector, finalMsg)
	}
	n.mvbaLock.RUnlock()

	// Encode Wi (vector of n-f locks)
	data, err := utils.Encode(lockVector)
	if err != nil {
		return nil, fmt.Errorf("failed to encode lock vector Wi: %w", err)
	}

	lockVectorIndexs := make([]uint64, len(lockVector))
	for i, fm := range lockVector {
		lockVectorIndexs[i] = n.ClusterIndex[fm.Proposer]
	}

	n.Logger.Debug("prepared Wi data", "epoch", epoch, "lockVector", lockVectorIndexs, "lockCount", len(lockVector))
	return data, nil
}

// CommitBlocksFromWi decodes Wi data and commits blocks from the lock vector
// For sDumbo: extracts proposers from lock vector and commits corresponding blocks from ledger
func (n *Node) CommitBlocksFromWi(epoch uint64, wiData []byte) {
	if len(wiData) == 0 {
		n.Logger.Warn("no Wi data to decode, cannot commit blocks", "epoch", epoch)
		return
	}

	// Decode Wi (lock vector)
	var lockVector []*FINALMsg
	if err := utils.Decode(wiData, &lockVector); err != nil {
		n.Logger.Error("failed to decode Wi data", "epoch", epoch, "error", err)
		return
	}

	lockVectorIndexs := make([]uint64, len(lockVector))
	for i, fm := range lockVector {
		lockVectorIndexs[i] = n.ClusterIndex[fm.Proposer]
	}

	// Extract proposer names from lock vector
	proposersInWi := make(map[string]bool)
	for _, finalMsg := range lockVector {
		proposersInWi[finalMsg.Proposer] = true
	}

	// Commit blocks from proposers in Wi
	n.Lock.RLock()
	blocks := make([]*Block, 0)
	if epochBlocks, exists := n.ledger.Blocks[epoch]; exists {
		for _, block := range epochBlocks {
			// Only commit blocks whose proposers are in Wi
			if proposersInWi[block.Proposer] {
				blocks = append(blocks, block)
			}
		}
	}
	n.Lock.RUnlock()

	// Commit the filtered blocks
	for _, block := range blocks {
		n.commitBlock(epoch, block)
	}

	n.Logger.Debug("committed blocks from Wi", "epoch", epoch, "lockVector", lockVectorIndexs)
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
			return n.getOrCreateMVBAInstance(epoch).Wrap()
		},
		GetOrCreateSMVBAPB1: n.getOrCreateSMVBAPB1,
		GetOrCreateSMVBAPB2: n.getOrCreateSMVBAPB2,
		GetOrCreateSMVBALE:  n.getOrCreateSMVBALE,
		BroadcastFinishMsg: func(msg interface{}) error {
			return n.broadcastFinishMsg(convertToLocalFinishMsg(msg.(*smvba.FINISHMsg)))
		},
		BroadcastDoneMsg: func(msg interface{}) error {
			return n.broadcastDoneMsg(convertToLocalDoneMsg(msg.(*smvba.DONEMsg)))
		},
		BroadcastPreVoteMsg: func(msg interface{}) error {
			return n.broadcastPreVoteMsg(convertToLocalPreVoteMsg(msg.(*smvba.PREVOTEMsg)))
		},
		BroadcastVoteMsg: func(msg interface{}) error {
			return n.broadcastVoteMsg(convertToLocalVoteMsg(msg.(*smvba.VOTEMsg)))
		},
		BroadcastHaltMsg: func(msg interface{}) error {
			return n.broadcastHaltMsg(convertToLocalHaltMsg(msg.(*smvba.HALTMsg)))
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
// Message Converters - Convert between common and local types
// ============================================================================

func convertToLocalFinishMsg(msg *smvba.FINISHMsg) *FINISHMsg {
	return &FINISHMsg{
		Proposer: msg.Proposer,
		ID:       msg.ID,
		View:     msg.View,
		V:        msg.V,
		Sigma:    msg.Sigma,
	}
}

func convertFromLocalFinishMsg(msg *FINISHMsg) *smvba.FINISHMsg {
	return &smvba.FINISHMsg{
		Proposer: msg.Proposer,
		ID:       msg.ID,
		View:     msg.View,
		V:        msg.V,
		Sigma:    msg.Sigma,
	}
}

func convertToLocalDoneMsg(msg *smvba.DONEMsg) *DONEMsg {
	return &DONEMsg{
		Proposer: msg.Proposer,
		ID:       msg.ID,
		View:     msg.View,
		Share:    msg.Share,
	}
}

func convertFromLocalDoneMsg(msg *DONEMsg) *smvba.DONEMsg {
	return &smvba.DONEMsg{
		Proposer: msg.Proposer,
		ID:       msg.ID,
		View:     msg.View,
		Share:    msg.Share,
	}
}

func convertToLocalPreVoteMsg(msg *smvba.PREVOTEMsg) *PREVOTEMsg {
	return &PREVOTEMsg{
		Proposer: msg.Proposer,
		ID:       msg.ID,
		View:     msg.View,
		Leader:   msg.Leader,
		Yes:      msg.Yes,
		V:        msg.V,
		Sigma:    msg.Sigma,
		NoShare:  msg.NoShare,
	}
}

func convertFromLocalPreVoteMsg(msg *PREVOTEMsg) *smvba.PREVOTEMsg {
	return &smvba.PREVOTEMsg{
		Proposer: msg.Proposer,
		ID:       msg.ID,
		View:     msg.View,
		Leader:   msg.Leader,
		Yes:      msg.Yes,
		V:        msg.V,
		Sigma:    msg.Sigma,
		NoShare:  msg.NoShare,
	}
}

func convertToLocalVoteMsg(msg *smvba.VOTEMsg) *VOTEMsg {
	return &VOTEMsg{
		Proposer:      msg.Proposer,
		ID:            msg.ID,
		View:          msg.View,
		Leader:        msg.Leader,
		Yes:           msg.Yes,
		V:             msg.V,
		Sigma1:        msg.Sigma1,
		Stage2Share:   msg.Stage2Share,
		SigmaPN:       msg.SigmaPN,
		UnlockedShare: msg.UnlockedShare,
	}
}

func convertFromLocalVoteMsg(msg *VOTEMsg) *smvba.VOTEMsg {
	return &smvba.VOTEMsg{
		Proposer:      msg.Proposer,
		ID:            msg.ID,
		View:          msg.View,
		Leader:        msg.Leader,
		Yes:           msg.Yes,
		V:             msg.V,
		Sigma1:        msg.Sigma1,
		Stage2Share:   msg.Stage2Share,
		SigmaPN:       msg.SigmaPN,
		UnlockedShare: msg.UnlockedShare,
	}
}

func convertToLocalHaltMsg(msg *smvba.HALTMsg) *HALTMsg {
	return &HALTMsg{
		Proposer: msg.Proposer,
		ID:       msg.ID,
		View:     msg.View,
		Leader:   msg.Leader,
		V:        msg.V,
		Sigma2:   msg.Sigma2,
	}
}

func convertFromLocalHaltMsg(msg *HALTMsg) *smvba.HALTMsg {
	return &smvba.HALTMsg{
		Proposer: msg.Proposer,
		ID:       msg.ID,
		View:     msg.View,
		Leader:   msg.Leader,
		V:        msg.V,
		Sigma2:   msg.Sigma2,
	}
}

// ============================================================================
// Message Handlers - Delegate to Common SMVBA Manager
// ============================================================================

// handleFinishMsg handles incoming FINISH messages
func (n *Node) handleFinishMsg(m *FINISHMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandleFinishMsg(convertFromLocalFinishMsg(m), mvbaInst.Wrap())
}

// handleDoneMsg handles incoming DONE messages
func (n *Node) handleDoneMsg(m *DONEMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandleDoneMsg(convertFromLocalDoneMsg(m), mvbaInst.Wrap())
}

// handlePreVoteMsg handles PREVOTE messages
func (n *Node) handlePreVoteMsg(m *PREVOTEMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandlePreVoteMsg(convertFromLocalPreVoteMsg(m), mvbaInst.Wrap())
}

// handleVoteMsg handles VOTE messages
func (n *Node) handleVoteMsg(m *VOTEMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandleVoteMsg(convertFromLocalVoteMsg(m), mvbaInst.Wrap())
}

// handleHaltMsg handles HALT messages
func (n *Node) handleHaltMsg(m *HALTMsg) {
	mvbaInst := n.getOrCreateMVBAInstance(m.ID)
	manager := n.getSMVBAManager()
	manager.HandleHaltMsg(convertFromLocalHaltMsg(m), mvbaInst.Wrap())
}
