package aleabft

import (
	"strconv"
	"sync"
	"time"

	"octopus/broadcast_primitive/aba"
	"octopus/broadcast_primitive/cbc"
	"octopus/common/base"
	"octopus/common/control"
	"octopus/common/utils"
	"octopus/config"
)

// VCBC, queue entries and FILL-GAP replies use the same certified bytes.
var proposalCodec = base.ProposalCodec{'A', 'L', 'P', 1}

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

	agreement  *agreement
	timing     broadcastTiming
	abaInbox   chan agreementMessage
	queueReady chan struct{}
	stopCh     chan struct{}

	recoveryLock       sync.RWMutex
	recovery           map[string]FillerMsg
	recoveryFloor      map[uint64]uint64
	recoveryRetention  uint64
	recoveryArchiveMu  sync.Mutex
	recoveryArchiveDir string

	// broadcastWait notifies BroadcastLoop when there's space in queues
	broadcastWait chan struct{}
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
		abaInbox:           make(chan agreementMessage, 256),
		queueReady:         make(chan struct{}, 1),
		recovery:           make(map[string]FillerMsg),
		recoveryFloor:      make(map[uint64]uint64, nodeNum),
		recoveryRetention:  calculateRecoveryRetention(uint64(queueSize), uint64(conf.Round)),
		stopCh:             make(chan struct{}),
		broadcastWait:      make(chan struct{}, 1),
	}
	n.abaTransport = control.New(n.BaseNode, "Alea-BFT", reflectedTypesMap, func(tag uint8, _ interface{}) bool { return tag >= ABA_BVALTag && tag <= ABA_FINISHTag })
	n.agreement = newAgreement(n, n.abaTransport.Broadcast)
	return n
}

func calculateRecoveryRetention(queueSize, rounds uint64) uint64 {
	retention := 2 * queueSize
	if retention < 8 {
		retention = 8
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

// RunLoop owns all agreement state, including the ordered delivery cursor.
func (n *Node) RunLoop() {
	agreementRounds := n.agreementRoundCount()
	n.agreement.run()
	close(n.stopCh)
	n.Logger.Info("RunLoop finished all rounds", "agreementRounds", agreementRounds, "slotsPerProposer", n.roundNumber)
	n.Logger.Info("Agreement transport diagnostics", "counters", n.abaTransport.Snapshot())
	n.BaseNode.CalculateAndLogStatistics(n.stats, n.BatchSize, agreementRounds, nil)
	select {
	case n.statisticsFinish <- true:
	default:
	}
}

// BroadcastLoop continuously proposes this node's values through CBC (VCBC core).
// It blocks when this node's queue depth reaches the configured queue size.
func (n *Node) BroadcastLoop() {
	n.Logger.Info("BroadcastLoop started", "node", n.Name, "rounds", n.roundNumber)
	for slot := uint64(0); slot < n.roundNumber; slot++ {
		// Count in-flight VCBCs too. Their slots are reserved before Enqueue.
		for slot >= n.queues.HeadSlot(n.Index)+n.queueSize {
			select {
			case <-n.broadcastWait:
			case <-n.stopCh:
				return
			}
		}

		dataSN := slot*uint64(n.NodeNum) + n.Index
		block := n.newBlock(slot)
		payload, err := proposalCodec.Encode(block)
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

func (n *Node) newABA(round uint64) *aba.AsynchronousBinaryAgreement {
	nVal := n.NodeNum
	f := n.GetFaultyNum()
	t := n.QuorumNum
	local := n.ClusterAddr[n.Name] + ":" + strconv.Itoa(n.ClusterPort[n.Name])

	return aba.NewABA(
		n.Name,
		abaName(round, n.Name),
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
}

// startVCBCListener receives VCBC outcomes and feeds queue/recovery state.
func (n *Node) startVCBCListener(cbcInst *cbc.ConsistentBroadcaster) {
	for d := range cbcInst.ReturnDataChan() {
		n.onVCBCDelivered(cbcInst, d)
	}
}

// onVCBCDelivered updates queue and recovery cache after a local VCBC delivery.
func (n *Node) onVCBCDelivered(cbcInst *cbc.ConsistentBroadcaster, decision cbc.Decision) {
	block := &base.Block{}
	if err := proposalCodec.Decode(decision.Data, block); err != nil {
		n.Logger.Error("failed to decode VCBC decision", "error", err)
		return
	}
	if proposer, ok := n.ClusterName[block.ProposerID]; !ok || proposer != block.Proposer || decision.Proposer != proposer ||
		block.Epoch >= n.roundNumber || decision.DataSN != block.Epoch*uint64(n.NodeNum)+block.ProposerID {
		return
	}
	n.timing.finish(decision.DataSN, block.ProposerID, time.Now())
	n.enqueueBlock(block, decision.Data, decision.FinalSig)

	// Queue/recovery state now owns everything needed by Alea and FILL-GAP.
	// Discard the CBC echo/value caches for this DataSN while retaining CBC's
	// small released tombstone to reject delayed duplicates.
	cbcInst.Release(decision.DataSN)
}

// Publish the proof before making its block available to agreement and FILL-GAP.
func (n *Node) enqueueBlock(block *base.Block, value, proof []byte) {
	id := block.Epoch*uint64(n.NodeNum) + block.ProposerID
	n.stats.SetBroadcastStartTime(id, block.Timestamp)
	n.stats.SetBroadcastEndTimeIfAbsent(id, time.Now().UnixNano())
	n.rememberRecoveryProof(block.ProposerID, block.Epoch, proof)
	if n.queues.Enqueue(block.ProposerID, block.Epoch, value) {
		select {
		case n.queueReady <- struct{}{}:
		default:
		}
	}
}

func (n *Node) rememberRecoveryProof(proposerID, slot uint64, finalSig []byte) {
	key := n.recoveryKey(proposerID, slot)
	n.recoveryLock.Lock()
	if slot < n.recoveryFloor[proposerID] {
		n.recoveryLock.Unlock()
		return
	}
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
	if slot < n.recoveryFloor[proposerID] {
		n.recoveryLock.Unlock()
		return
	}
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
	n.recoveryLock.RLock()
	floor := n.recoveryFloor[proposerID]
	var toArchive []FillerMsg
	for slot := floor; slot < cutoff; slot++ {
		if filler, ok := n.recovery[n.recoveryKey(proposerID, slot)]; ok && len(filler.Value) > 0 {
			toArchive = append(toArchive, filler)
		}
	}
	n.recoveryLock.RUnlock()

	for _, filler := range toArchive {
		if err := n.storeArchivedRecovery(filler); err != nil && n.Logger != nil {
			n.Logger.Error("cannot archive recovery entry", "proposerID", filler.ProposerID, "slot", filler.Slot, "error", err)
		}
	}

	n.recoveryLock.Lock()
	if n.recoveryFloor == nil {
		n.recoveryFloor = make(map[uint64]uint64)
	}
	for slot := n.recoveryFloor[proposerID]; slot < cutoff; slot++ {
		delete(n.recovery, n.recoveryKey(proposerID, slot))
	}
	if cutoff > n.recoveryFloor[proposerID] {
		n.recoveryFloor[proposerID] = cutoff
	}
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
