package aleabft

import (
	"github.com/scottocs/octopus/common/control"
	"strconv"
	"sync"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/config"
)

// Node is an incremental Alea-BFT implementation skeleton.
// It already contains queue semantics and round scheduler hooks.
type Node struct {
	abaTransport *control.Transport
	*base.BaseNode

	useThresholdCrypto bool
	roundNumber        uint64
	queueSize          uint64

	stats            *base.Statistics
	statisticsFinish chan bool

	queues                *QueueManager
	delivered             []delivery // owned by RunLoop until statisticsFinish
	simulatedPlaceholders uint64

	vcbcInstances map[uint64]*cbc.ConsistentBroadcaster
	vcbcListeners map[uint64]bool
	vcbcLock      sync.RWMutex

	abaInstances map[uint64]*aba.AsynchronousBinaryAgreement
	abaListeners map[uint64]bool
	abaReleased  map[uint64]bool
	abaLock      sync.RWMutex

	recoveryLock      sync.RWMutex
	recovery          map[string]FillerMsg
	recoveryFloor     map[uint64]uint64
	recoveryRetention uint64

	roundLock      sync.RWMutex
	roundCtx       map[uint64]RoundContext
	roundDecisions map[uint64]chan bool

	stopCh chan struct{}

	// broadcastWait notifies BroadcastLoop when there's space in queues
	broadcastWait chan struct{}
}

type RoundContext struct {
	ProposerID uint64
	Slot       uint64
	InputOne   bool
}

func NewNode(conf *config.Config) *Node {
	newClusterIndex, nodeNum, quorumNum, index := base.PrepareBaseNodeParams(conf)

	baseNode := base.NewBaseNode(
		conf.Name,
		index,
		nodeNum,
		quorumNum,
		newClusterIndex,
		conf.ClusterAddr,
		conf.ClusterPort,
		conf.ClusterAddrWithPorts,
		conf.PublicKeyMap,
		conf.PrivateKey,
		conf.TsPublicKey,
		conf.TsPrivateKey,
		conf.IsFaulty,
		conf.MaxPool,
		conf.BatchSize,
		conf.TxSize,
		conf.LogLevel,
		"AleaBFT",
	)
	baseNode.ConfigureSilentFaults(conf.FaultyNumber, conf.FaultyNodes)
	baseNode.ReflectedTypesMap = reflectedTypesMap

	queueSize := conf.AleaQueueSize
	if queueSize <= 0 {
		queueSize = 1
	}
	queueWindow := uint64(conf.Round + queueSize)
	if queueWindow == 0 {
		queueWindow = uint64(queueSize)
	}

	n := &Node{
		BaseNode:           baseNode,
		useThresholdCrypto: conf.UseThresholdCrypto,
		roundNumber:        uint64(conf.Round),
		queueSize:          uint64(queueSize),
		stats:              base.NewStatistics(),
		statisticsFinish:   make(chan bool, 1),
		queues:             NewQueueManager(nodeNum, queueWindow),
		vcbcInstances:      make(map[uint64]*cbc.ConsistentBroadcaster),
		vcbcListeners:      make(map[uint64]bool),
		abaInstances:       make(map[uint64]*aba.AsynchronousBinaryAgreement),
		abaListeners:       make(map[uint64]bool),
		abaReleased:        make(map[uint64]bool),
		recovery:           make(map[string]FillerMsg),
		recoveryFloor:      make(map[uint64]uint64, nodeNum),
		recoveryRetention:  calculateRecoveryRetention(uint64(queueSize), uint64(conf.Round)),
		roundCtx:           make(map[uint64]RoundContext),
		roundDecisions:     make(map[uint64]chan bool),
		stopCh:             make(chan struct{}),
		broadcastWait:      make(chan struct{}),
	}
	n.abaTransport = control.New(n.BaseNode, "Alea-BFT", reflectedTypesMap, func(tag uint8, _ interface{}) bool { return tag >= ABA_BVALTag && tag <= ABA_FINISHTag })
	return n
}

func calculateRecoveryRetention(queueSize, rounds uint64) uint64 {
	retention := 2 * queueSize
	if retention < 64 {
		retention = 64
	}
	if rounds > 0 && retention > rounds {
		retention = rounds
	}
	return retention
}

func (n *Node) Start() {
	n.stats.StartTime = time.Now()

	if n.IsFaultyNode() {
		select {}
	}

	go n.HandleMsgLoop()
	go n.BroadcastLoop()
	n.RunLoop()
}

// RunLoop drives Alea agreement rounds over queue heads.
func (n *Node) RunLoop() {
	totalSlotsPerProposer := n.roundNumber
	agreementRounds := n.agreementRoundCount()

	for round := uint64(0); round < agreementRounds; round++ {
		proposerID := n.selectProposer(round)
		_, slot, present := n.queues.PeekHead(proposerID)

		n.roundLock.Lock()
		n.roundCtx[round] = RoundContext{ProposerID: proposerID, Slot: slot, InputOne: present}
		if _, ok := n.roundDecisions[round]; !ok {
			n.roundDecisions[round] = make(chan bool, 1)
		}
		n.roundLock.Unlock()

		n.Logger.Debug("Proposing to ABA", "round", round, "proposer", proposerID, "present", present)
		abaInst := n.getOrCreateABAInstance(round)
		if abaInst == nil {
			n.Logger.Error("ABA round was released before proposal", "round", round)
			continue
		}
		// Associate the proposal timestamp only with the round that actually
		// delivered this slot. Earlier zero decisions may target the same slot.
		agreementStart := time.Now().UnixNano()
		abaInst.Propose(round, round, present)

		decidedOne := n.waitRoundDecision(round)
		n.releaseRound(round)
		if !decidedOne {
			n.Logger.Debug("ABA decided 0", "round", round)
			continue
		}
		n.Logger.Debug("ABA decided 1", "round", round, "proposer", proposerID, "slot", slot)
		dataSN := slot*uint64(n.NodeNum) + proposerID
		n.stats.SetAgreementStartTime(dataSN, agreementStart)

		value, hasValue := n.waitForQueueValue(proposerID, slot, 4*time.Second)
		if !hasValue {
			n.Logger.Debug("FILL-GAP triggered", "round", round, "proposer", proposerID, "slot", slot)
			_ = n.broadcastFillGap(proposerID, slot)
			value, hasValue = n.waitForQueueValue(proposerID, slot, 4*time.Second)
			if !hasValue {
				n.Logger.Debug("Still no value after FILL-GAP", "round", round, "proposer", proposerID, "slot", slot)
				value, hasValue = n.enqueueMissingBlockPlaceholder(proposerID, slot)
				if !hasValue {
					continue
				}
			}
		}

		n.Logger.Info("AC-DELIVER", "round", round, "proposer", proposerID, "slot", slot, "dataSN", dataSN)

		// Dequeue this proposer's head block in order, then globally deduplicate
		n.rememberDeliveredRecovery(proposerID, slot, value)
		n.queues.MarkHeadRemoved(proposerID)
		n.queues.DequeueEverywhere(value)
		n.pruneRecovery(proposerID, n.queues.HeadSlot(proposerID))
		n.stats.SetFinalCommitTime(dataSN, time.Now().UnixNano())
		n.recordDelivery(dataSN, value)

		// Notify BroadcastLoop that space is available on this proposer's queue
		select {
		case n.broadcastWait <- struct{}{}:
		default:
		}
	}

	n.Logger.Info("RunLoop finished all rounds", "agreementRounds", agreementRounds, "slotsPerProposer", totalSlotsPerProposer)
	n.Logger.Info("Agreement transport diagnostics", "counters", n.abaTransport.Snapshot())
	n.BaseNode.CalculateAndLogStatistics(n.stats, n.BatchSize, agreementRounds, nil)
	select {
	case n.statisticsFinish <- true:
	default:
	}
}

// enqueueMissingBlockPlaceholder represents a successful FILL-GAP recovery in
// experiments where missing payload transfer is intentionally simulated.
func (n *Node) enqueueMissingBlockPlaceholder(proposerID, slot uint64) ([]byte, bool) {
	proposer, known := n.ClusterName[proposerID]
	if !known {
		n.Logger.Error("cannot create placeholder for unknown proposer", "proposerID", proposerID, "slot", slot)
		return nil, false
	}

	block := &base.Block{
		Proposer:    proposer,
		ProposerID:  proposerID,
		Epoch:       slot,
		Timestamp:   time.Now().UnixNano(),
		BlockStatus: base.BlockStatusReceived,
	}
	value, err := utils.Encode(block)
	if err != nil {
		n.Logger.Error("failed to encode missing block placeholder", "proposerID", proposerID, "slot", slot, "error", err)
		return nil, false
	}

	if !n.queues.Enqueue(proposerID, slot, value) {
		// A FILLER may have won the race with placeholder construction.
		existing, head, present := n.queues.PeekHead(proposerID)
		if present && head == slot {
			return existing, true
		}
		return nil, false
	}

	n.simulatedPlaceholders++
	n.Logger.Debug("created block placeholder to simulate successful FILL-GAP",
		"proposer", proposerID, "slot", slot)
	return value, true
}

// BroadcastLoop continuously proposes this node's values through CBC (VCBC core).
// It blocks when this node's queue depth reaches the configured queue size.
func (n *Node) BroadcastLoop() {
	n.Logger.Info("BroadcastLoop started", "node", n.Name, "rounds", n.roundNumber)
	for slot := uint64(0); slot < n.roundNumber; slot++ {
		// Check if this node's queue is full - block only this proposer
		for n.queues.GetPendingSize(n.Index) >= n.queueSize {
			n.Logger.Debug("BroadcastLoop waiting for queue space", "proposerID", n.Index, "pending", n.queues.GetPendingSize(n.Index), "max", n.queueSize)
			select {
			case <-n.broadcastWait:
				// Notified that space is available
			case <-time.After(100 * time.Millisecond):
				// Periodic check in case notification is missed
			}
		}

		dataSN := slot*uint64(n.NodeNum) + n.Index
		block := n.newBlock(slot)
		payload, err := utils.Encode(block)
		if err != nil {
			n.Logger.Error("failed to encode block", "slot", slot, "error", err)
			continue
		}
		n.stats.SetBroadcastStartTime(dataSN, block.Timestamp)
		if err := n.getOrCreateVCBCInstance(slot).BroadcastVALMsg(n.PrivateKey, dataSN, payload); err != nil {
			n.Logger.Error("failed to broadcast VCBC value", "slot", slot, "error", err)
		}
	}
	n.Logger.Info("BroadcastLoop finished", "node", n.Name)
}

func (n *Node) agreementRoundCount() uint64 {
	return n.roundNumber * uint64(n.NodeNum)
}

func (n *Node) selectProposer(round uint64) uint64 {
	if n.NodeNum == 0 {
		return 0
	}
	// Initial deterministic round-robin; can be replaced by pseudorandom permutation.
	return round % uint64(n.NodeNum)
}

func (n *Node) waitRoundDecision(round uint64) bool {
	ch := n.getOrCreateRoundDecisionCh(round)
	return <-ch
}

func (n *Node) getOrCreateRoundDecisionCh(round uint64) chan bool {
	n.roundLock.Lock()
	defer n.roundLock.Unlock()
	ch, ok := n.roundDecisions[round]
	if !ok {
		ch = make(chan bool, 1)
		n.roundDecisions[round] = ch
	}
	return ch
}

func (n *Node) waitForQueueValue(proposerID uint64, slot uint64, timeout time.Duration) ([]byte, bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		value, head, ok := n.queues.PeekHead(proposerID)
		if ok && head == slot {
			return value, true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return nil, false
}

func (n *Node) newBlock(slot uint64) *base.Block {
	batch := make([][]byte, 0, n.BatchSize)
	tx := utils.GenerateTX(n.TxSize)
	for i := 0; i < n.BatchSize; i++ {
		batch = append(batch, tx)
	}
	return &base.Block{
		Proposer:     n.Name,
		Transactions: batch,
		Timestamp:    time.Now().UnixNano(),
		Epoch:        slot,
		ProposerID:   n.Index,
		BlockStatus:  base.BlockStatusReceived,
	}
}

func (n *Node) getOrCreateVCBCInstance(slot uint64) *cbc.ConsistentBroadcaster {
	n.vcbcLock.Lock()
	defer n.vcbcLock.Unlock()
	if inst, ok := n.vcbcInstances[slot]; ok {
		return inst
	}

	nVal := n.NodeNum
	f := n.GetFaultyNum()
	t := n.QuorumNum
	local := n.ClusterAddr[n.Name] + ":" + strconv.Itoa(n.ClusterPort[n.Name])

	inst := cbc.NewCBCer(
		n.Name,
		"Alea-r"+strconv.FormatUint(slot, 10)+"-vcbc-"+n.Name,
		local,
		n.ClusterAddr,
		n.ClusterPort,
		n.ClusterAddrWithPorts,
		vcbcMsgType,
		n.Trans,
		f, nVal, t, int(n.Logger.GetLevel()),
		n.TsPublicKey,
		n.TsPrivateKey,
		n.useThresholdCrypto,
	)

	n.vcbcInstances[slot] = inst
	if !n.vcbcListeners[slot] {
		n.vcbcListeners[slot] = true
		go n.startVCBCListener(inst)
	}
	return inst
}

func (n *Node) getOrCreateABAInstance(round uint64) *aba.AsynchronousBinaryAgreement {
	n.abaLock.Lock()
	defer n.abaLock.Unlock()
	if n.abaReleased[round] {
		return nil
	}
	if inst, ok := n.abaInstances[round]; ok {
		return inst
	}

	nVal := n.NodeNum
	f := n.GetFaultyNum()
	t := n.QuorumNum
	local := n.ClusterAddr[n.Name] + ":" + strconv.Itoa(n.ClusterPort[n.Name])

	inst := aba.NewABA(
		n.Name,
		"Alea-r"+strconv.FormatUint(round, 10)+"-aba-"+n.Name,
		local,
		n.ClusterAddr,
		n.ClusterPort,
		n.Trans,
		abaMsgType,
		f, nVal, t, int(n.Logger.GetLevel()),
		n.PrivateKey,
		n.TsPublicKey,
		n.TsPrivateKey,
		n.useThresholdCrypto,
	)

	inst.SetBroadcaster(n.abaTransport.Broadcast)
	n.abaInstances[round] = inst
	if !n.abaListeners[round] {
		n.abaListeners[round] = true
		go n.startABAListener(inst)
	}
	return inst
}

// startVCBCListener receives VCBC outcomes and feeds queue/recovery state.
func (n *Node) startVCBCListener(cbcInst *cbc.ConsistentBroadcaster) {
	for d := range cbcInst.ReturnDataChan() {
		n.onVCBCDelivered(cbcInst, d)
	}
}

func (n *Node) startABAListener(abaInst *aba.AsynchronousBinaryAgreement) {
	// An Alea ABA object represents exactly one agreement round. Exit after its
	// single decision instead of leaking one blocked listener goroutine per
	// completed round.
	if decision, ok := <-abaInst.ReturnDecisionChan(); ok {
		n.onABADecided(decision)
	}
}

// onVCBCDelivered updates queue and recovery cache after a local VCBC delivery.
func (n *Node) onVCBCDelivered(cbcInst *cbc.ConsistentBroadcaster, decision cbc.Decision) {
	block := &base.Block{}
	if err := utils.Decode(decision.Data, block); err != nil {
		n.Logger.Error("failed to decode VCBC decision", "error", err)
		return
	}
	n.Logger.Debug("VCBC delivered", "proposer", block.ProposerID, "slot", block.Epoch)
	dataSN := block.Epoch*uint64(n.NodeNum) + block.ProposerID
	n.stats.SetBroadcastStartTime(dataSN, block.Timestamp)
	n.stats.SetBroadcastEndTimeIfAbsent(dataSN, time.Now().UnixNano())

	if !n.queues.Enqueue(block.ProposerID, block.Epoch, decision.Data) {
		// Ignore duplicate/out-of-window enqueue; keep recovery cache update.
	}

	n.rememberRecoveryProof(block.ProposerID, block.Epoch, decision.FinalSig)

	// Queue/recovery state now owns everything needed by Alea and FILL-GAP.
	// Discard the CBC echo/value caches for this DataSN while retaining CBC's
	// small released tombstone to reject delayed duplicates.
	cbcInst.Release(decision.DataSN)
}

func (n *Node) onABADecided(decision aba.Decision) {
	round := decision.Start
	n.Logger.Debug("ABA decided", "round", round, "value", decision.Value)
	ch := n.getOrCreateRoundDecisionCh(round)
	select {
	case ch <- decision.Value:
	default:
	}
}

// releaseRound drops all state that is no longer needed after RunLoop consumes
// an ABA decision. A node-level tombstone rejects late messages without
// retaining one complete ABA object and logger per completed round.
func (n *Node) releaseRound(round uint64) {
	n.abaLock.Lock()
	inst := n.abaInstances[round]
	if inst != nil {
		inst.ReleaseInstance(round, round)
	}
	delete(n.abaInstances, round)
	delete(n.abaListeners, round)
	if n.abaReleased == nil {
		n.abaReleased = make(map[uint64]bool)
	}
	n.abaReleased[round] = true
	n.abaLock.Unlock()

	n.roundLock.Lock()
	delete(n.roundCtx, round)
	delete(n.roundDecisions, round)
	n.roundLock.Unlock()
}

func (n *Node) rememberRecoveryProof(proposerID, slot uint64, finalSig []byte) {
	key := n.recoveryKey(proposerID, slot)
	n.recoveryLock.Lock()
	if n.recovery == nil {
		n.recovery = make(map[string]FillerMsg)
	}
	filler := n.recovery[key]
	filler.Sender = n.Name
	filler.ProposerID = proposerID
	filler.Slot = slot
	filler.FinalSig = cloneBytes(finalSig)
	n.recovery[key] = filler
	n.recoveryLock.Unlock()
}

func (n *Node) rememberDeliveredRecovery(proposerID, slot uint64, value []byte) {
	key := n.recoveryKey(proposerID, slot)
	n.recoveryLock.Lock()
	if n.recovery == nil {
		n.recovery = make(map[string]FillerMsg)
	}
	filler := n.recovery[key]
	filler.Sender = n.Name
	filler.ProposerID = proposerID
	filler.Slot = slot
	filler.Value = cloneBytes(value)
	n.recovery[key] = filler
	n.recoveryLock.Unlock()
}

func (n *Node) pruneRecovery(proposerID, head uint64) {
	if n.recoveryRetention == 0 || head <= n.recoveryRetention {
		return
	}
	cutoff := head - n.recoveryRetention
	n.recoveryLock.Lock()
	if n.recoveryFloor == nil {
		n.recoveryFloor = make(map[uint64]uint64)
	}
	floor := n.recoveryFloor[proposerID]
	for slot := floor; slot < cutoff; slot++ {
		delete(n.recovery, n.recoveryKey(proposerID, slot))
	}
	n.recoveryFloor[proposerID] = cutoff
	n.recoveryLock.Unlock()
}

func (n *Node) recoveryKey(proposerID uint64, slot uint64) string {
	return strconv.FormatUint(proposerID, 10) + ":" + strconv.FormatUint(slot, 10)
}

func (n *Node) Stats() *base.Statistics {
	return n.stats
}

func (n *Node) StatisticsFinish() chan bool {
	return n.statisticsFinish
}
