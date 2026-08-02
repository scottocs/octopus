package smvba

import (
	"crypto/ed25519"
	"fmt"

	"go.dedis.ch/kyber/v3/share"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/sign"
)

// SMVBAManager manages the common SMVBA protocol logic
type SMVBAManager struct {
	protocol SMVBAProtocol
	context  *SMVBAContext
}

// SMVBAContext holds the context needed for SMVBA operations
type SMVBAContext struct {
	// Node information
	NodeName     string
	NodeIndex    uint64
	NodeNum      int
	QuorumNum    int
	ClusterName  map[uint64]string
	ClusterIndex map[string]uint64

	// Cryptographic keys
	PrivateKey         ed25519.PrivateKey
	TsPrivateKey       *share.PriShare
	TsPublicKey        *share.PubPoly
	UseThresholdCrypto bool // whether to use threshold signatures

	// Channels
	NextEpoch chan uint64

	// Callback functions
	GetOrCreateMVBAInstance func(epoch uint64) interface{}
	GetOrCreateSMVBAPB1     func(epoch uint64, view uint64) *pb.ProvableBroadcaster
	GetOrCreateSMVBAPB2     func(epoch uint64, view uint64) *pb.ProvableBroadcaster
	GetOrCreateSMVBALE      func(epoch uint64, view uint64) *le.LeaderElection
	BroadcastFinishMsg      func(msg interface{}) error
	BroadcastDoneMsg        func(msg interface{}) error
	BroadcastPreVoteMsg     func(msg interface{}) error
	BroadcastVoteMsg        func(msg interface{}) error
	BroadcastHaltMsg        func(msg interface{}) error
	CommitBlock             func(epoch uint64, block interface{})

	// Logger
	Logger interface {
		Debug(msg string, keysAndValues ...interface{})
		Info(msg string, keysAndValues ...interface{})
		Warn(msg string, keysAndValues ...interface{})
		Error(msg string, keysAndValues ...interface{})
	}

	// Lock for MVBA state
	MVBALock interface {
		Lock()
		Unlock()
		RLock()
		RUnlock()
	}
}

// NewSMVBAManager creates a new SMVBA manager
func NewSMVBAManager(protocol SMVBAProtocol, context *SMVBAContext) *SMVBAManager {
	return &SMVBAManager{
		protocol: protocol,
		context:  context,
	}
}

// ============================================================================
// SMVBA Initialization
// ============================================================================

// StartSMVBA initiates the SMVBA protocol for an epoch
// This is called after the broadcast phase completes
func (m *SMVBAManager) StartSMVBA(epoch uint64) {
	mvbaInst := m.context.GetOrCreateMVBAInstance(epoch)
	if mvbaInst == nil {
		return
	}
	mi := mvbaInst.(MVBAInstanceInterface)

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	if mi.GetStatus() != MVBAStatusInit {
		status := mi.GetStatus()
		m.context.MVBALock.Unlock()
		m.context.Logger.Debug("SMVBA already in progress", "epoch", epoch, "status", status)
		return
	}
	// Mark as starting to prevent concurrent starts
	mi.SetStatus(MVBAStatusPB1)
	currentView := mi.GetView()
	m.context.MVBALock.Unlock()

	// Prepare Wi data (protocol-specific)
	data, err := m.protocol.PrepareWiData(epoch)
	if err != nil {
		m.context.Logger.Debug("skipping SMVBA due to insufficient progress", "epoch", epoch, "error", err)
		// Reset status to allow retry later
		m.context.MVBALock.Lock()
		if !mi.IsRetired() {
			mi.SetStatus(MVBAStatusInit)
		}
		m.context.MVBALock.Unlock()
		return
	}

	// Save original Wi data for view changes
	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	mi.SetOriginalWiData(data)
	m.context.MVBALock.Unlock()

	// Start SMVBA PB1
	pb1Inst := m.context.GetOrCreateSMVBAPB1(epoch, currentView)
	if pb1Inst == nil {
		return
	}

	// Start listener for PB1 outputs (before broadcasting)
	go m.ListenSMVBAPB1Outputs(epoch, pb1Inst, mvbaInst)

	// Calculate unique data sequence number
	dataSN := epoch*uint64(m.context.NodeNum) + m.context.NodeIndex

	m.context.Logger.Debug("starting SMVBA with Wi data", "epoch", epoch, "dataSN", dataSN)

	if err := pb1Inst.BroadcastVALMsg(m.context.PrivateKey, dataSN, data, nil); err != nil {
		m.context.Logger.Error("failed to broadcast in SMVBA PB1", "epoch", epoch, "error", err)
		return
	}
}

// ============================================================================
// SPB Phase 1 (PB1) - Broadcast Working Vector Wi
// ============================================================================

// listenSMVBAPB1Outputs listens for SMVBA PB1 outputs
func (m *SMVBAManager) ListenSMVBAPB1Outputs(epoch uint64, pb1Inst *pb.ProvableBroadcaster, mvbaInst interface{}) {
	valueCh := pb1Inst.ReturnValueChan()
	lockCh := pb1Inst.ReturnLockChan()
	mi := mvbaInst.(MVBAInstanceInterface)

	// Listen for PB1 lock outputs (proposer path)
	go func() {
		for {
			select {
			case lock := <-lockCh:
				m.onSMVBAPB1LockReceived(epoch, lock, mvbaInst)
			case <-mi.Done():
				return
			}
		}
	}()

	// Listen for PB1 value outputs (non-proposer path)
	go func() {
		for {
			select {
			case value := <-valueCh:
				m.onSMVBAPB1ValueReceived(epoch, value, mvbaInst)
			case <-mi.Done():
				return
			}
		}
	}()
}

// onSMVBAPB1LockReceived is called when SMVBA PB1 lock is received
func (m *SMVBAManager) onSMVBAPB1LockReceived(epoch uint64, lock pb.LockOutput, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)
	if mi.IsRetired() {
		return
	}

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	if len(mi.GetLockedValue()) == 0 {
		mi.SetLockedValue(lock.ValueHash)
		mi.SetLockedSigma1(lock.LockSig)
	}
	alreadyStartedPB2 := mi.GetPB2Started()
	currentView := mi.GetView()
	m.context.MVBALock.Unlock()

	// Start PB2 with (vs, σ1) as input
	if !alreadyStartedPB2 {
		go m.startSMVBAPB2(epoch, currentView, lock.Proposer, lock.ValueHash, lock.LockSig, mvbaInst)
	}
}

// onSMVBAPB1ValueReceived is called when SMVBA PB1 value is received
func (m *SMVBAManager) onSMVBAPB1ValueReceived(epoch uint64, value pb.ValueOutput, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)
	if mi.IsRetired() {
		return
	}

	// Compute hash of the value
	valueHash := utils.GenMsgHashSum(value.Data)

	// Save the value from PB1
	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	mi.SetPB1Value(value.Proposer, value.Data)

	if len(mi.GetLockedValue()) == 0 {
		mi.SetLockedValue(valueHash)
	}
	m.context.MVBALock.Unlock()
}

// ============================================================================
// SPB Phase 2 (PB2) - Broadcast Value Hash with σ1
// ============================================================================

// startSMVBAPB2 starts the second phase of SPB
func (m *SMVBAManager) startSMVBAPB2(epoch uint64, view uint64, proposer string, valueHash []byte, sigma1 []byte, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)
	if mi.IsRetired() {
		return
	}

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	if mi.GetPB2Started() {
		m.context.MVBALock.Unlock()
		return
	}
	mi.SetPB2Started(true)
	// Only advance status if it hasn't already advanced past PB2
	if mi.GetStatus() < MVBAStatusPB2 {
		mi.SetStatus(MVBAStatusPB2)
	}
	m.context.MVBALock.Unlock()

	pb2Inst := m.context.GetOrCreateSMVBAPB2(epoch, view)
	if pb2Inst == nil {
		return
	}

	// Start listener for PB2 outputs (before broadcasting)
	go m.listenSMVBAPB2Outputs(epoch, view, pb2Inst, proposer, mvbaInst)

	// Input (vs, σ1) to PB2
	dataSN := epoch*uint64(m.context.NodeNum) + m.context.NodeIndex

	if err := pb2Inst.BroadcastVALMsg(m.context.PrivateKey, dataSN, valueHash, sigma1); err != nil {
		m.context.Logger.Error("failed to broadcast in SMVBA PB2", "epoch", epoch, "error", err)
		return
	}
}

// listenSMVBAPB2Outputs listens for SMVBA PB2 outputs
func (m *SMVBAManager) listenSMVBAPB2Outputs(epoch uint64, view uint64, pb2Inst *pb.ProvableBroadcaster, proposer string, mvbaInst interface{}) {
	valueCh := pb2Inst.ReturnValueChan()
	lockCh := pb2Inst.ReturnLockChan()
	mi := mvbaInst.(MVBAInstanceInterface)

	// Listen for PB2 lock outputs
	go func() {
		for {
			select {
			case lock := <-lockCh:
				m.onSMVBAPB2LockReceived(epoch, view, lock, mvbaInst)
			case <-mi.Done():
				return
			}
		}
	}()

	// Listen for PB2 value outputs
	go func() {
		for {
			select {
			case <-valueCh:
			case <-mi.Done():
				return
			}
		}
	}()
}

// onSMVBAPB2LockReceived is called when SMVBA PB2 lock is received
func (m *SMVBAManager) onSMVBAPB2LockReceived(epoch uint64, view uint64, lock pb.LockOutput, mvbaInst interface{}) {
	if mvbaInst.(MVBAInstanceInterface).IsRetired() {
		return
	}
	finishMsg := &FINISHMsg{
		Proposer: lock.Proposer,
		ID:       epoch,
		View:     view,
		V:        lock.ValueHash,
		Sigma:    lock.LockSig,
	}

	if err := m.context.BroadcastFinishMsg(finishMsg); err != nil {
		m.context.Logger.Error("failed to broadcast FINISH", "epoch", epoch, "error", err)
	}
}

// HandleFinishMsg handles incoming FINISH messages
func (m *SMVBAManager) HandleFinishMsg(msg *FINISHMsg, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)
	alreadyStartedSMVBALE := false

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	currentView := mi.GetView()
	if msg.View != currentView {
		m.context.Logger.Debug("ignoring FINISH from different view", "epoch", msg.ID, "msgView", msg.View, "currentView", currentView, "proposer", msg.Proposer)
		m.context.MVBALock.Unlock()
		return
	}

	if mi.GetStatus() == MVBAStatusDone || mi.GetLeaderDecided() {
		alreadyStartedSMVBALE = true
	}

	if mi.GetStatus() == MVBAStatusPB1 {
		mi.SetStatus(MVBAStatusFinish)
	}
	mi.SetPB2ValueReceived(msg.Proposer, msg)
	receivedCount := mi.GetPB2ValueReceivedCount()

	if receivedCount >= m.context.QuorumNum && !alreadyStartedSMVBALE {
		mi.SetStatus(MVBAStatusDone)
		finishMsgIndexs := make([]uint64, receivedCount)
		proposers := mi.GetPB2ValueReceivedProposers()
		for i, proposer := range proposers {
			finishMsgIndexs[i] = m.context.ClusterIndex[proposer]
		}
		m.context.Logger.Debug("received n-f FINISH messages from"+fmt.Sprint(finishMsgIndexs)+", starting leader election", "epoch", msg.ID)
		m.context.MVBALock.Unlock()
		go m.startLeaderElection(msg.ID, mvbaInst)
		return
	}
	m.context.MVBALock.Unlock()
}

// ============================================================================
// Leader Election Phase
// ============================================================================

// startLeaderElection starts the leader election for SMVBA
func (m *SMVBAManager) startLeaderElection(epoch uint64, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)
	if mi.IsRetired() {
		return
	}

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	if mi.GetStatus() != MVBAStatusDone || mi.GetLeaderDecided() {
		m.context.MVBALock.Unlock()
		return
	}
	currentView := mi.GetView()
	m.context.MVBALock.Unlock()

	leInst := m.context.GetOrCreateSMVBALE(epoch, currentView)
	if leInst == nil {
		return
	}

	// Start listener before starting election
	go m.listenLeaderDecision(epoch, leInst, mvbaInst)

	// Send DONE message
	doneMsg := &DONEMsg{
		Proposer: m.context.NodeName,
		ID:       epoch,
		View:     currentView,
		Share:    nil,
	}

	if err := m.context.BroadcastDoneMsg(doneMsg); err != nil {
		m.context.Logger.Error("failed to broadcast DONE", "epoch", epoch, "error", err)
	}

	m.context.Logger.Debug("started leader election and sent DONE", "epoch", epoch)

	// Start election
	// Combine epoch and view to create a unique instance ID for leader election
	// This ensures different views elect different leaders
	leInstanceID := epoch*10000 + currentView
	if err := leInst.StartElection(m.context.PrivateKey, leInstanceID); err != nil {
		m.context.Logger.Error("failed to start leader election", "epoch", epoch, "view", currentView, "error", err)
		return
	}
}

// listenLeaderDecision listens for leader election results
func (m *SMVBAManager) listenLeaderDecision(epoch uint64, leInst *le.LeaderElection, mvbaInst interface{}) {
	decideCh := leInst.ReturnDecisionChan()
	mi := mvbaInst.(MVBAInstanceInterface)

	select {
	case decision := <-decideCh:
		if !mi.IsRetired() {
			m.context.Logger.Debug("leader elected", "epoch", epoch, "leader", decision.Leader)
			m.onLeaderElected(epoch, decision, mvbaInst)
		}
	case <-mi.Done():
	}
}

// onLeaderElected is called when a leader is elected
func (m *SMVBAManager) onLeaderElected(epoch uint64, decision le.LeaderDecision, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	mi.SetLeaderDecided(true)
	leaderIdx := m.context.ClusterIndex[decision.Leader]
	mi.SetElectedLeader(leaderIdx)
	m.context.MVBALock.Unlock()

	// Enter PreVote phase
	go m.enterVotingPhase(epoch, mvbaInst)
}

// HandleDoneMsg handles incoming DONE messages
func (m *SMVBAManager) HandleDoneMsg(msg *DONEMsg, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	currentView := mi.GetView()
	if msg.View != currentView {
		m.context.Logger.Debug("ignoring DONE from different view", "epoch", msg.ID, "msgView", msg.View, "currentView", currentView, "proposer", msg.Proposer)
		m.context.MVBALock.Unlock()
		return
	}

	if mi.GetStatus() >= MVBAStatusDone {
		m.context.MVBALock.Unlock()
		return
	}

	mi.SetDoneReceived(msg.Proposer, true)
	receivedCount := mi.GetDoneReceivedCount()

	f := m.context.NodeNum - m.context.QuorumNum
	if receivedCount >= f+1 {
		mi.SetStatus(MVBAStatusDone)
		m.context.Logger.Debug("received f+1 DONE messages, starting leader election", "epoch", msg.ID, "received", receivedCount, "f", f)
		m.context.MVBALock.Unlock()
		go m.startLeaderElection(msg.ID, mvbaInst)
		return
	}
	m.context.MVBALock.Unlock()
}

// ============================================================================
// Voting Phase - PreVote, Vote, and Halt
// ============================================================================

// enterVotingPhase enters the voting phase of SMVBA
func (m *SMVBAManager) enterVotingPhase(epoch uint64, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	if mi.GetStatus() >= MVBAStatusPreVote {
		m.context.MVBALock.Unlock()
		return
	}
	mi.SetStatus(MVBAStatusPreVote)
	currentView := mi.GetView()
	leader := mi.GetElectedLeader()

	leaderName := m.context.ClusterName[leader]
	finishMsg := mi.GetPB2ValueReceived(leaderName)

	if finishMsg != nil {
		// Short-cut path: leader has FINISH message and Wi data
		leaderWiData := mi.GetPB1Value(leaderName)
		mi.SetStatus(MVBAStatusHalt)
		mi.SetHaltSent(true)
		mi.SetHalted(true)
		mi.SetStatus(MVBAStatusDecided)
		mi.SetDecidedValue(finishMsg.V)
		mi.SetDecidedSigma2(finishMsg.Sigma)
		pb2ValueReceivedProposers := mi.GetPB2ValueReceivedProposers()
		m.context.MVBALock.Unlock()

		finishMsgIndexs := make([]uint64, len(pb2ValueReceivedProposers))
		for i, proposer := range pb2ValueReceivedProposers {
			finishMsgIndexs[i] = m.context.ClusterIndex[proposer]
		}
		m.context.Logger.Debug("short-cut: receive Finish from:"+fmt.Sprint(finishMsgIndexs)+", sending HALT",
			"epoch", epoch, "leader", leaderName)

		haltMsg := &HALTMsg{
			Proposer: m.context.NodeName,
			ID:       epoch,
			View:     currentView,
			Leader:   leader,
			V:        finishMsg.V,
			Sigma2:   finishMsg.Sigma,
		}

		if err := m.context.BroadcastHaltMsg(haltMsg); err != nil {
			m.context.Logger.Error("failed to broadcast HALT in short-cut", "epoch", epoch, "error", err)
			return
		}

		m.protocol.CommitBlocksFromWi(epoch, leaderWiData)
		return
	}

	// Leader doesn't have FINISH message - send PreVote-No to trigger view change
	m.context.MVBALock.Unlock()

	m.context.Logger.Debug("leader has no FINISH, sending PreVote-No",
		"epoch", epoch, "leader", leaderName, "leaderIndex", leader)
	m.sendPreVoteNo(epoch, currentView, leader)
}

// sendPreVoteYes sends a PreVote-Yes message
func (m *SMVBAManager) sendPreVoteYes(epoch uint64, view uint64, leader uint64, v []byte, sigma []byte) {
	m.context.Logger.Debug("sending PreVote-Yes with lock", "epoch", epoch, "leader", leader)
	prevoteMsg := &PREVOTEMsg{
		Proposer: m.context.NodeName,
		ID:       epoch,
		View:     view,
		Leader:   leader,
		Yes:      true,
		V:        v,
		Sigma:    sigma,
		NoShare:  nil,
	}
	if err := m.context.BroadcastPreVoteMsg(prevoteMsg); err != nil {
		m.context.Logger.Error("failed to broadcast PreVote-Yes", "epoch", epoch, "error", err)
	}
}

// sendPreVoteNo sends a PreVote-No message with threshold signature share
func (m *SMVBAManager) sendPreVoteNo(epoch uint64, view uint64, leader uint64) {
	m.context.Logger.Debug("sending PreVote-No (no lock)", "epoch", epoch, "leader", leader)

	noDigestBytes, err := m.encodePreVoteNoDigest(epoch, view, leader)
	if err != nil {
		m.context.Logger.Error("failed to encode digest for PreVote-No share", "epoch", epoch, "error", err)
		return
	}

	var noShare []byte
	if m.context.UseThresholdCrypto {
		noShare = sign.SignTSPartial(m.context.TsPrivateKey, noDigestBytes)
	} else {
		// Simulation mode: use dummy signature
		noShare = []byte("dummy_prevote_no_sig")
	}

	prevoteMsg := &PREVOTEMsg{
		Proposer: m.context.NodeName,
		ID:       epoch,
		View:     view,
		Leader:   leader,
		Yes:      false,
		V:        nil,
		Sigma:    nil,
		NoShare:  noShare,
	}
	if err := m.context.BroadcastPreVoteMsg(prevoteMsg); err != nil {
		m.context.Logger.Error("failed to broadcast PreVote-No", "epoch", epoch, "error", err)
	}
}

// HandlePreVoteMsg handles PREVOTE messages
func (m *SMVBAManager) HandlePreVoteMsg(msg *PREVOTEMsg, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	currentView := mi.GetView()
	if msg.View != currentView {
		m.context.Logger.Debug("ignoring PREVOTE from different view", "epoch", msg.ID, "msgView", msg.View, "currentView", currentView, "proposer", msg.Proposer)
		m.context.MVBALock.Unlock()
		return
	}

	if mi.GetPreVoteReceived(msg.Proposer) != nil {
		m.context.MVBALock.Unlock()
		return
	}

	mi.SetPreVoteReceived(msg.Proposer, msg)
	if msg.Yes {
		mi.IncrementPreVoteYesCount()
		if len(msg.V) > 0 && len(mi.GetLockedValue()) == 0 {
			mi.SetLockedValue(msg.V)
			mi.SetLockedSigma1(msg.Sigma)
		}
	} else {
		mi.IncrementPreVoteNoCount()
	}

	yesCount := mi.GetPreVoteYesCount()
	noCount := mi.GetPreVoteNoCount()
	threshold := m.context.QuorumNum
	alreadyVoted := mi.GetStatus() >= MVBAStatusVote
	lockedValue := mi.GetLockedValue()
	lockedSigma1 := mi.GetLockedSigma1()
	m.context.MVBALock.Unlock()

	if yesCount >= threshold && !alreadyVoted {
		m.context.Logger.Debug("received n-f PreVote-Yes", "epoch", msg.ID)
		go m.sendVoteYes(msg.ID, msg.View, msg.Leader, lockedValue, lockedSigma1, mvbaInst)
	} else if noCount >= threshold && !alreadyVoted {
		m.context.Logger.Debug("received n-f PreVote-No", "epoch", msg.ID)
		go m.sendVoteNo(msg.ID, msg.View, msg.Leader, mvbaInst)
	}
}

// sendVoteYes sends a Vote-Yes message
func (m *SMVBAManager) sendVoteYes(epoch uint64, view uint64, leader uint64, v []byte, sigma1 []byte, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	if mi.GetStatus() >= MVBAStatusVote {
		m.context.MVBALock.Unlock()
		return
	}
	mi.SetStatus(MVBAStatusVote)
	m.context.MVBALock.Unlock()

	m.context.Logger.Debug("sending Vote-Yes", "epoch", epoch, "leader", leader)

	// Use PB EchoDigest format for Stage2Share (same as LOCK signature)
	leaderName := m.context.ClusterName[leader]
	leaderDataSN := epoch*uint64(m.context.NodeNum) + leader

	echoDigest := pb.EchoDigest{
		Tag:       "LOCK",
		Proposer:  leaderName,
		DataSN:    leaderDataSN,
		ValueHash: v,
	}
	digestBytes, err := utils.Encode(echoDigest)
	if err != nil {
		m.context.Logger.Error("failed to encode PB Echo digest for Stage2Share", "epoch", epoch, "error", err)
		return
	}

	var stage2Share []byte
	if m.context.UseThresholdCrypto {
		stage2Share = sign.SignTSPartial(m.context.TsPrivateKey, digestBytes)
	} else {
		// Simulation mode: use dummy signature
		stage2Share = []byte("dummy_vote_yes_sig")
	}

	voteMsg := &VOTEMsg{
		Proposer:      m.context.NodeName,
		ID:            epoch,
		View:          view,
		Leader:        leader,
		Yes:           true,
		V:             v,
		Sigma1:        sigma1,
		Stage2Share:   stage2Share,
		SigmaPN:       nil,
		UnlockedShare: nil,
	}

	if err := m.context.BroadcastVoteMsg(voteMsg); err != nil {
		m.context.Logger.Error("failed to broadcast Vote-Yes", "epoch", epoch, "error", err)
	}
}

// sendVoteNo sends a Vote-No message
func (m *SMVBAManager) sendVoteNo(epoch uint64, view uint64, leader uint64, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	if mi.GetStatus() >= MVBAStatusVote {
		m.context.MVBALock.Unlock()
		return
	}
	mi.SetStatus(MVBAStatusVote)

	var preVoteNoShares [][]byte
	prevoteReceivedList := mi.GetAllPreVoteReceived()
	for _, prevote := range prevoteReceivedList {
		if !prevote.Yes && len(prevote.NoShare) > 0 {
			preVoteNoShares = append(preVoteNoShares, prevote.NoShare)
		}
	}
	m.context.MVBALock.Unlock()

	m.context.Logger.Debug("sending Vote-No", "epoch", epoch, "leader", leader, "noShareCount", len(preVoteNoShares))

	var sigmaPN []byte
	if len(preVoteNoShares) >= m.context.QuorumNum {
		noDigestBytes, err := m.encodePreVoteNoDigest(epoch, view, leader)
		if err != nil {
			m.context.Logger.Error("failed to encode digest for σPN aggregation", "epoch", epoch, "error", err)
			return
		}

		if m.context.UseThresholdCrypto {
			sigmaPN, err = sign.AssembleIntactTSPartialSafe(preVoteNoShares, m.context.TsPublicKey, noDigestBytes, m.context.QuorumNum, m.context.NodeNum)
			if err != nil {
				m.context.Logger.Error("failed to aggregate σPN from PreVote-No shares", "epoch", epoch, "error", err)
				return
			}
		} else {
			// Simulation mode: use dummy aggregated signature
			sigmaPN = []byte("dummy_sigma_pn")
		}
		m.context.Logger.Debug("successfully aggregated σPN from PreVote-No shares", "epoch", epoch)
	} else {
		m.context.Logger.Warn("insufficient PreVote-No shares for σPN aggregation", "epoch", epoch, "have", len(preVoteNoShares), "need", m.context.QuorumNum)
		sigmaPN = []byte{}
	}

	unlockedDigestBytes, err := m.encodeUnlockedDigest(epoch, view, leader)
	if err != nil {
		m.context.Logger.Error("failed to encode digest for Unlocked share", "epoch", epoch, "error", err)
		return
	}

	var unlockedShare []byte
	if m.context.UseThresholdCrypto {
		unlockedShare = sign.SignTSPartial(m.context.TsPrivateKey, unlockedDigestBytes)
		m.context.Logger.Debug("unlockedShare", "size", len(unlockedShare))
	} else {
		// Simulation mode: use dummy signature
		unlockedShare = []byte("dummy_vote_no_sig")
	}

	voteMsg := &VOTEMsg{
		Proposer:      m.context.NodeName,
		ID:            epoch,
		View:          view,
		Leader:        leader,
		Yes:           false,
		V:             nil,
		Sigma1:        nil,
		Stage2Share:   nil,
		SigmaPN:       sigmaPN,
		UnlockedShare: unlockedShare,
	}

	if err := m.context.BroadcastVoteMsg(voteMsg); err != nil {
		m.context.Logger.Error("failed to broadcast Vote-No", "epoch", epoch, "error", err)
	}
}

// HandleVoteMsg handles VOTE messages
func (m *SMVBAManager) HandleVoteMsg(msg *VOTEMsg, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	currentView := mi.GetView()
	if msg.View != currentView {
		m.context.Logger.Debug("ignoring VOTE from different view", "epoch", msg.ID, "msgView", msg.View, "currentView", currentView, "proposer", msg.Proposer)
		m.context.MVBALock.Unlock()
		return
	}

	if mi.GetVoteReceived(msg.Proposer) != nil {
		m.context.MVBALock.Unlock()
		return
	}

	mi.SetVoteReceived(msg.Proposer, msg)
	if msg.Yes {
		mi.IncrementVoteYesCount()
		if len(msg.Stage2Share) > 0 {
			mi.SetStage2Share(msg.Proposer, msg.Stage2Share)
		}
	} else {
		mi.IncrementVoteNoCount()
	}

	yesCount := mi.GetVoteYesCount()
	noCount := mi.GetVoteNoCount()
	threshold := m.context.QuorumNum
	alreadyHalted := mi.GetStatus() >= MVBAStatusHalt

	var stage2ShareList [][]byte
	var decidedValue []byte
	if yesCount >= threshold {
		stage2Shares := mi.GetAllStage2Shares()
		// Sort shares by node index to ensure proper TBLS recovery order
		// Filter out empty or invalid shares
		for i := uint64(0); i < uint64(m.context.NodeNum); i++ {
			nodeName := m.context.ClusterName[i]
			if share, exists := stage2Shares[nodeName]; exists && len(share) > 0 {
				stage2ShareList = append(stage2ShareList, share)
			}
		}
		decidedValue = mi.GetLockedValue()
	}
	m.context.MVBALock.Unlock()

	if yesCount >= threshold && !alreadyHalted {
		m.context.Logger.Debug("received n-f Vote-Yes, aggregating σ2", "epoch", msg.ID, "shareCount", len(stage2ShareList))
		go m.sendHaltWithAggregation(msg.ID, msg.View, msg.Leader, decidedValue, stage2ShareList, mvbaInst)
	} else if noCount >= threshold && !alreadyHalted {
		m.context.Logger.Debug("received n-f Vote-No, initiating view change", "epoch", msg.ID, "currentView", msg.View)
		go m.handleViewChange(msg.ID, currentView, msg.Leader, mvbaInst)
	}
}

// sendHaltWithAggregation aggregates σ2 and sends HALT
func (m *SMVBAManager) sendHaltWithAggregation(epoch uint64, view uint64, leader uint64, v []byte, stage2Shares [][]byte, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	if mi.GetStatus() >= MVBAStatusHalt {
		m.context.MVBALock.Unlock()
		return
	}
	mi.SetStatus(MVBAStatusHalt)
	mi.SetHaltSent(true)

	leaderName := m.context.ClusterName[leader]
	leaderWiData := mi.GetPB1Value(leaderName)
	m.context.MVBALock.Unlock()

	var sigma2 []byte
	// Validate we have enough valid shares for threshold signature recovery
	if len(stage2Shares) < m.context.QuorumNum {
		m.context.Logger.Error("insufficient Stage2Shares to aggregate", "epoch", epoch,
			"have", len(stage2Shares), "need", m.context.QuorumNum)
		return
	}

	if len(stage2Shares) > 0 {
		// Use PB EchoDigest format for σ2 (same as LOCK signature)
		leaderName := m.context.ClusterName[leader]
		leaderDataSN := epoch*uint64(m.context.NodeNum) + leader

		echoDigest := pb.EchoDigest{
			Tag:       "LOCK",
			Proposer:  leaderName,
			DataSN:    leaderDataSN,
			ValueHash: v,
		}
		digestBytes, err := utils.Encode(echoDigest)
		if err != nil {
			m.context.Logger.Error("failed to encode PB Echo digest for σ2 aggregation", "epoch", epoch, "error", err)
			return
		}

		if m.context.UseThresholdCrypto {
			// Attempt threshold signature recovery with error handling
			sigma2, err = sign.AssembleIntactTSPartialSafe(stage2Shares, m.context.TsPublicKey, digestBytes, m.context.QuorumNum, m.context.NodeNum)
			if err != nil {
				m.context.Logger.Error("failed to aggregate threshold signatures", "epoch", epoch,
					"error", err, "shareCount", len(stage2Shares))
				return
			}
		} else {
			// Simulation mode: use dummy aggregated signature
			sigma2 = []byte("dummy_sigma2")
		}
	} else {
		m.context.Logger.Error("no Stage2Shares to aggregate", "epoch", epoch)
		return
	}

	m.context.Logger.Debug("aggregated σ2, sending HALT and decide", "epoch", epoch)

	haltMsg := &HALTMsg{
		Proposer: m.context.NodeName,
		ID:       epoch,
		View:     view,
		Leader:   leader,
		V:        v,
		Sigma2:   sigma2,
	}

	if err := m.context.BroadcastHaltMsg(haltMsg); err != nil {
		m.context.Logger.Error("failed to broadcast HALT", "epoch", epoch, "error", err)
		return
	}

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	mi.SetHalted(true)
	mi.SetStatus(MVBAStatusDecided)
	mi.SetDecidedValue(v)
	mi.SetDecidedSigma2(sigma2)
	m.context.MVBALock.Unlock()

	m.protocol.CommitBlocksFromWi(epoch, leaderWiData)
}

// handleViewChange handles view change
func (m *SMVBAManager) handleViewChange(epoch uint64, currentView uint64, leader uint64, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	if mi.GetStatus() >= MVBAStatusHalt {
		m.context.MVBALock.Unlock()
		return
	}
	if mi.GetView() != currentView {
		m.context.MVBALock.Unlock()
		return
	}

	var voteNoShares [][]byte
	voteReceivedList := mi.GetAllVoteReceived()
	for _, vote := range voteReceivedList {
		if !vote.Yes && len(vote.UnlockedShare) > 0 {
			voteNoShares = append(voteNoShares, vote.UnlockedShare)
		}
		if !vote.Yes && len(vote.UnlockedShare) == 0 {
			m.context.Logger.Warn("vote no unlocked share is empty", "proposer", vote.Proposer)
		}
	}
	m.context.MVBALock.Unlock()

	var sigmaVN []byte
	if len(voteNoShares) >= m.context.QuorumNum {
		unlockedDigestBytes, err := m.encodeUnlockedDigest(epoch, currentView, leader)
		if err != nil {
			m.context.Logger.Error("failed to encode digest for σVN aggregation", "epoch", epoch, "error", err)
			return
		}

		if m.context.UseThresholdCrypto {
			sigmaVN, err = sign.AssembleIntactTSPartialSafe(voteNoShares, m.context.TsPublicKey, unlockedDigestBytes, m.context.QuorumNum, m.context.NodeNum)
			if err != nil {
				m.context.Logger.Error("failed to aggregate σVN from Vote-No shares", "epoch", epoch, "error", err)
				return
			}
		} else {
			// Simulation mode: use dummy aggregated signature
			sigmaVN = []byte("dummy_sigma_vn")
		}
		m.context.Logger.Debug("aggregated σVN from Vote-No shares", "epoch", epoch, "view", currentView)
	} else {
		m.context.Logger.Warn("insufficient Vote-No shares for σVN aggregation", "epoch", epoch, "have", len(voteNoShares), "need", m.context.QuorumNum)
		return
	}

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	mi.IncrementView()
	newView := mi.GetView()

	m.context.Logger.Debug("view change: entering new view",
		"epoch", epoch,
		"oldView", currentView,
		"newView", newView,
		"sigmaVN", len(sigmaVN) > 0)

	mi.ResetViewState()
	// Get original Wi data for new view (preserved from view 0)
	originalWiData := mi.GetOriginalWiData()
	m.context.MVBALock.Unlock()

	go m.startNewView(epoch, newView, originalWiData, mvbaInst)
}

// startNewView starts a new view after view change
func (m *SMVBAManager) startNewView(epoch uint64, view uint64, inputValue []byte, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)
	if mi.IsRetired() {
		return
	}
	m.context.Logger.Debug("starting new view with SPB", "epoch", epoch, "view", view)

	pb1Inst := m.context.GetOrCreateSMVBAPB1(epoch, view)
	if pb1Inst == nil {
		return
	}
	go m.ListenSMVBAPB1Outputs(epoch, pb1Inst, mvbaInst)

	dataSN := epoch*uint64(m.context.NodeNum) + m.context.NodeIndex + view*1000

	if err := pb1Inst.BroadcastVALMsg(m.context.PrivateKey, dataSN, inputValue, nil); err != nil {
		m.context.Logger.Error("failed to broadcast in new view PB1", "epoch", epoch, "view", view, "error", err)
		return
	}
}

// HandleHaltMsg handles HALT messages
func (m *SMVBAManager) HandleHaltMsg(msg *HALTMsg, mvbaInst interface{}) {
	mi := mvbaInst.(MVBAInstanceInterface)

	m.context.MVBALock.Lock()
	if mi.IsRetired() {
		m.context.MVBALock.Unlock()
		return
	}
	if mi.GetHalted() {
		m.context.MVBALock.Unlock()
		return
	}

	if mi.GetHaltReceived(msg.Proposer) != nil {
		m.context.MVBALock.Unlock()
		return
	}

	// Do NOT filter HALT by local elected-leader: a node that is still in view V may
	// receive a valid HALT from nodes that have already completed view V+1 with a
	// different elected leader. The σ2 threshold signature is self-verifying; any HALT
	// whose σ2 validates is a legitimate terminal certificate and must be accepted.

	if len(msg.Sigma2) == 0 {
		m.context.Logger.Warn("received HALT message without σ2", "epoch", msg.ID, "proposer", msg.Proposer)
		m.context.MVBALock.Unlock()
		return
	}

	leaderName := m.context.ClusterName[msg.Leader]
	leaderDataSN := msg.ID*uint64(m.context.NodeNum) + msg.Leader

	echoDigest := pb.EchoDigest{
		Tag:       "LOCK",
		Proposer:  leaderName,
		DataSN:    leaderDataSN,
		ValueHash: msg.V,
	}
	digestBytes, err := utils.Encode(echoDigest)
	if err != nil {
		m.context.Logger.Error("failed to encode PB Echo digest for σ2 verification", "epoch", msg.ID, "error", err)
		m.context.MVBALock.Unlock()
		return
	}

	if m.context.UseThresholdCrypto {
		ok, verifyErr := sign.VerifyTS(m.context.TsPublicKey, digestBytes, msg.Sigma2)
		if verifyErr != nil || !ok {
			m.context.Logger.Warn("invalid PB Lock signature σ2 in HALT message",
				"epoch", msg.ID,
				"proposer", msg.Proposer,
				"leader", msg.Leader,
				"leaderName", leaderName,
				"ok", ok,
				"error", verifyErr)
			m.context.MVBALock.Unlock()
			return
		}
	}
	// In simulation mode, skip verification

	mi.SetHaltReceived(msg.Proposer, msg)
	haltCount := mi.GetHaltReceivedCount()
	haltSent := mi.GetHaltSent()

	if haltCount >= m.context.QuorumNum && !mi.GetHalted() {
		mi.SetHalted(true)
		mi.SetStatus(MVBAStatusDecided)
		mi.SetDecidedValue(msg.V)
		mi.SetDecidedSigma2(msg.Sigma2)

		leaderName := m.context.ClusterName[msg.Leader]
		leaderWiData := mi.GetPB1Value(leaderName)
		m.context.MVBALock.Unlock()

		m.context.Logger.Debug("received n-f HALT messages, amplifying and deciding", "epoch", msg.ID)

		if !haltSent {
			amplifyMsg := &HALTMsg{
				Proposer: m.context.NodeName,
				ID:       msg.ID,
				View:     msg.View,
				Leader:   msg.Leader,
				V:        msg.V,
				Sigma2:   msg.Sigma2,
			}
			if err := m.context.BroadcastHaltMsg(amplifyMsg); err != nil {
				m.context.Logger.Error("failed to amplify HALT", "epoch", msg.ID, "error", err)
			}
		}

		m.protocol.CommitBlocksFromWi(msg.ID, leaderWiData)
	} else {
		m.context.MVBALock.Unlock()
	}
}

// ============================================================================
// Digest Encoding Helper Methods
// ============================================================================

// encodePreVoteNoDigest encodes the PreVote-No digest for threshold signature
func (m *SMVBAManager) encodePreVoteNoDigest(epoch, view, leader uint64) ([]byte, error) {
	digest := PreVoteNoDigest{
		MsgType: "PreVote-No",
		Epoch:   epoch,
		View:    view,
		Leader:  leader,
	}
	return utils.Encode(digest)
}

// encodeStage2Digest encodes the Stage2 digest for threshold signature
func (m *SMVBAManager) encodeStage2Digest(epoch, view, leader uint64, vHash []byte) ([]byte, error) {
	digest := Stage2Digest{
		Epoch:  epoch,
		View:   view,
		Leader: leader,
		Stage:  2,
		VHash:  vHash,
	}
	return utils.Encode(digest)
}

// encodeUnlockedDigest encodes the Unlocked digest for threshold signature
func (m *SMVBAManager) encodeUnlockedDigest(epoch, view, leader uint64) ([]byte, error) {
	digest := UnlockedDigest{
		MsgType: "Unlocked",
		Epoch:   epoch,
		View:    view,
		Leader:  leader,
	}
	return utils.Encode(digest)
}
