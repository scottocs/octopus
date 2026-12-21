package dumbong

import (
	"octopus/common/control"
	"os"
	"sync"
	"time"

	"octopus/broadcast_primitive/pb"
	"octopus/common/base"
	"octopus/common/smvba"
	"octopus/common/utils"
	"octopus/config"
	"octopus/conn"
)

const (
	payloadRecoveryTargetBytes = 256 << 20
	minPayloadRetentionSlots   = 4
	maxPayloadRetentionSlots   = 64
)

func calculatePayloadRetentionSlots(activeNodes, batchSize, txSize int) uint64 {
	bytesPerSlot := int64(activeNodes) * int64(batchSize) * int64(txSize+24)
	if bytesPerSlot <= 0 {
		return minPayloadRetentionSlots
	}
	slots := int64(payloadRecoveryTargetBytes) / bytesPerSlot
	if slots < minPayloadRetentionSlots {
		slots = minPayloadRetentionSlots
	}
	if slots > maxPayloadRetentionSlots {
		slots = maxPayloadRetentionSlots
	}
	return uint64(slots)
}

// Node represents a Dumbo-NG node
type Node struct {
	tockowlMode        bool
	tockowl            *tockowlState
	tockowlMu          sync.Mutex
	safety             *safetyState
	stopOnce           sync.Once
	agreementTransport *control.Transport
	*base.BaseNode     // Embedded base node with common fields

	useThresholdCrypto bool // whether to use threshold crypto

	ledger *Ledger

	rounds int // number of blocks each node should produce

	// Broadcast Process State
	broadcastLock      sync.RWMutex
	recentProposals    map[uint64][]signedProposal             // proposer -> bounded ring, protected by broadcastLock
	broadcastVotes     map[uint64]map[uint64]map[string]bool   // Epoch -> proposer -> voter -> voted
	broadcastVoteSigs  map[uint64]map[uint64]map[string][]byte // Epoch -> proposer -> voter -> sig share
	thresholdSigs      map[uint64]map[uint64][]byte            // Epoch -> proposer -> threshold sig (aggregated)
	currentCertVector  CertVector                              // proposer -> (current, digest, Σ)
	orderedIndices     map[uint64]uint64                       // ordered_j: number of batches from sender j totally ordered
	fixedTX            FixedTXRecord                           // fixed-TX_j[slot]: fixed transaction batches
	voteReady          map[uint64]chan struct{}                // Epoch -> channel to signal votes ready
	broadcastCertified map[uint64]bool                         // own slots whose vote state has been released
	payloadRetention   uint64                                  // decoded proposal slots per producer

	// Agreement Process State (SMVBA instances)
	mvbaInstances map[uint64]*MVBAInstance
	mvbaRetired   map[uint64]bool
	mvbaLock      sync.RWMutex

	// SMVBA component factory for managing PB1/PB2/LE instances
	smvbaFactory *smvba.SMVBAComponentFactory

	// Statistics
	stats            *Statistics
	statisticsFinish chan bool

	// Control channels
	measurementDone     chan struct{} // local measured payload window is complete
	measurementDoneOnce sync.Once
	mvbaReady           chan struct{} // signal when ready to start next MVBA
	currentMVBAEpoch    uint64        // current MVBA epoch
	stopChan            chan struct{} // signal to stop both processes
}

// NewNode creates a new Dumbo-NG node
func NewNode(conf *config.Config) *Node {
	// Prepare common BaseNode parameters
	newClusterIndex, nodeNum, quorumNum, index := base.PrepareBaseNodeParams(conf)

	// Initialize BaseNode
	label := "DumboNG"
	if conf.Protocol == "tockowl" {
		label = "TockOwl-NG"
	}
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
		label,
	)
	baseNode.ConfigureSilentFaults(conf.FaultyNumber, conf.FaultyNodes)
	// Add reflectedTypesMap to BaseNode
	baseNode.ReflectedTypesMap = reflectedTypesMap

	n := Node{
		BaseNode:           baseNode,
		useThresholdCrypto: conf.UseThresholdCrypto,
		tockowlMode:        conf.Protocol == "tockowl",
	}

	// Initialize protocol-specific fields
	n.ledger = base.NewCommonLedger()
	n.rounds = conf.Round
	n.safety = newSafetyState(&n)

	// Initialize broadcast process state
	n.recentProposals = make(map[uint64][]signedProposal, nodeNum)
	n.broadcastVotes = make(map[uint64]map[uint64]map[string]bool)
	n.broadcastVoteSigs = make(map[uint64]map[uint64]map[string][]byte)
	n.thresholdSigs = make(map[uint64]map[uint64][]byte)
	n.currentCertVector = make(CertVector)
	n.orderedIndices = make(map[uint64]uint64, nodeNum)
	n.fixedTX = make(FixedTXRecord, nodeNum)
	// Initialize ordered-indices to [0, ..., 0] for all nodes
	for i := 0; i < nodeNum; i++ {
		n.orderedIndices[uint64(i)] = 0
		n.fixedTX[uint64(i)] = make(map[uint64]*Block)
	}
	n.voteReady = make(map[uint64]chan struct{})
	n.broadcastCertified = make(map[uint64]bool)
	n.payloadRetention = calculatePayloadRetentionSlots(n.ActiveNodeCount(), n.BatchSize, n.TxSize)

	// Initialize agreement process state
	n.mvbaInstances = make(map[uint64]*MVBAInstance)
	n.mvbaRetired = make(map[uint64]bool)

	// Initialize SMVBA component factory
	n.agreementTransport = control.New(n.BaseNode, "Dumbo-NG", reflectedTypesMap, func(tag uint8, _ interface{}) bool {
		return tag == TockOwlControlTag || tag == MeasurementDoneTag || tag >= SMVBA_LE_SHARETag && tag <= SMVBA_HALTTag
	})
	smvbaConfig := &smvba.ComponentConfig{
		NodeName:             conf.Name,
		ProtocolName:         "DumboNG",
		ClusterAddr:          baseNode.ClusterAddr,
		ClusterPort:          baseNode.ClusterPort,
		ClusterAddrWithPorts: baseNode.ClusterAddrWithPorts,
		GetTransport:         func() *conn.NetworkTransport { return n.Trans },
		ControlBroadcast:     n.agreementTransport.Broadcast,
		NodeNum:              nodeNum,
		QuorumNum:            quorumNum,
		LogLevel:             int(n.Logger.GetLevel()),
		TsPublicKey:          conf.TsPublicKey,
		TsPrivateKey:         conf.TsPrivateKey,
		UseThresholdCrypto:   conf.UseThresholdCrypto,
	}
	n.smvbaFactory = smvba.NewSMVBAComponentFactory(smvbaConfig, smvbaPb1MsgType, smvbaPb2MsgType, smvbaLeMsgType)

	n.stats = base.NewStatistics()
	n.statisticsFinish = make(chan bool, 1)
	n.measurementDone = make(chan struct{})
	n.mvbaReady = make(chan struct{}, 1)
	n.currentMVBAEpoch = 0
	n.stopChan = make(chan struct{})

	return &n
}

// Start starts both broadcast and agreement processes
func (n *Node) Start() {
	n.stats.StartTime = time.Now()

	if n.IsFaultyNode() {
		select {}
	}

	// Start message handling loop
	go n.HandleMsgLoop()

	// Start broadcast process (continuous broadcasting)
	go n.BroadcastProcess()

	// Run agreement independently of transaction dissemination.
	go n.AgreementProcess()
	go n.safety.recoveryLoop()
	go n.safety.deliveryLoop()

	<-n.measurementDone
	n.calculateAndLogStatistics()
}

// BroadcastProcess advances a sender's slots one at a time. Slot s+1 starts
// only after q=n-f VOTE shares certify slot s, and carries that certificate.
// This sender loop runs independently of the SMVBA agreement process.
func (n *Node) BroadcastProcess() {
	n.Logger.Info("starting broadcast process")

	// Broadcast slots in sequence
	for Epoch := uint64(1); ; Epoch++ {
		select {
		case <-n.stopChan:
			return
		default:
		}

		// Proposal round+1 carries the certificate for the last measured slot.
		// A finite benchmark must then keep the continuous broadcast pipeline
		// alive until agreement has drained every measured payload. Otherwise,
		// proposers that reach round first stop contributing "new" certificates,
		// the n-f MVBA readiness condition becomes false, and lagging measured
		// payloads can never be ordered. Slots beyond round remain look-ahead only:
		// commitBlock excludes them from all paper metrics.
		if Epoch > uint64(n.rounds+1) &&
			n.stats.HasReachedExpectedBlocks(n.rounds*n.ActiveNodeCount()) {
			n.signalMeasurementDone()
		}

		var prevThresholdSig []byte
		if Epoch > 1 {
			n.broadcastLock.Lock()
			if n.thresholdSigs[Epoch-1] != nil {
				prevThresholdSig = append([]byte(nil), n.thresholdSigs[Epoch-1][n.Index]...)
			}
			delete(n.thresholdSigs, Epoch-1)
			n.broadcastLock.Unlock()
		}

		block := n.NewBlockWithSlot(Epoch, prevThresholdSig)
		n.Logger.Debug("broadcasting block", "Epoch", Epoch, "proposer", n.Name,
			"hasPrevSig", len(prevThresholdSig) > 0)

		if err := n.broadcastProposal(block, prevThresholdSig); err != nil {
			n.Logger.Error("failed to broadcast proposal", "Epoch", Epoch, "error", err)
			continue
		}

		// The notification is issued only after the slot certificate is built.
		n.waitForVoteShares(Epoch)
	}
}

// AgreementProcess selects one agreement engine over the shared NG broadcast layer.
func (n *Node) AgreementProcess() {
	if n.tockowlMode {
		n.runTockOwl()
		return
	}
	n.runAgreement()
}

func (n *Node) signalMeasurementDone() {
	n.measurementDoneOnce.Do(func() {
		close(n.measurementDone)
		if n.safety != nil {
			go func() { _ = n.broadcastMessage(MeasurementDoneMsg{Sender: n.Name}, MeasurementDoneTag) }()
		}
	})
}

// Stop stops both processes
func (n *Node) Stop() {
	n.stopOnce.Do(func() { close(n.stopChan) })
	if n.Trans != nil {
		_ = n.Trans.Close()
	}
	if n.safety != nil {
		n.safety.storeMu.Lock()
		_ = os.RemoveAll(n.safety.dir)
		n.safety.storeMu.Unlock()
	}
}

// calculateAndLogStatistics calculates and logs performance metrics
func (n *Node) calculateAndLogStatistics() {
	if n.agreementTransport != nil {
		n.Logger.Info("Agreement transport diagnostics", "counters", n.agreementTransport.Snapshot())
	}
	// Call base method for common statistics
	n.BaseNode.CalculateAndLogStatistics(n.stats, n.BatchSize, uint64(n.rounds), n.statisticsFinish)
}

// NewBlockWithSlot creates a new block for the given Epoch with previous threshold signature
func (n *Node) NewBlockWithSlot(Epoch uint64, prevThresholdSig []byte) *Block {
	var batch [][]byte
	if n.rounds < 0 || Epoch <= uint64(n.rounds) {
		tx := utils.GenerateTX(n.TxSize)
		batch = make([][]byte, n.BatchSize)
		for i := range batch {
			batch[i] = tx
		}
	}
	var previous []byte
	if Epoch > 1 && n.safety != nil {
		n.broadcastLock.RLock()
		previous = append([]byte(nil), n.safety.ownDigests[Epoch-1]...)
		n.broadcastLock.RUnlock()
	}
	return &Block{
		PrevDigest:       previous,
		Proposer:         n.Name,
		Transactions:     batch,
		Timestamp:        time.Now().UnixNano(),
		Epoch:            Epoch,
		ProposerID:       n.Index,
		PrevThresholdSig: prevThresholdSig,
	}
}

// receiveBlock stores a received block
func (n *Node) receiveBlock(epoch uint64, block *Block) {
	n.Lock.Lock()
	defer n.Lock.Unlock()

	if _, exists := n.ledger.Blocks[epoch]; !exists {
		n.ledger.Blocks[epoch] = make(map[uint64]*Block)
		n.ledger.BlockStatus[epoch] = make(map[uint64]uint8)
	}

	proposerID := n.ClusterIndex[block.Proposer]
	compact := *block
	compact.Transactions = nil
	compact.PrevThresholdSig = nil
	n.ledger.Blocks[epoch][proposerID] = &compact
	n.ledger.BlockStatus[epoch][proposerID] = BlockStatusReceived
}

// commitBlock commits a block to the ledger
func (n *Node) commitBlock(epoch uint64, block *Block) {
	n.commitCompactBlock(epoch, block, block != nil && len(block.Transactions) > 0)
}

func (n *Node) commitCompactBlock(epoch uint64, block *Block, hasTransactions bool) {
	if block == nil {
		return
	}
	n.Lock.Lock()
	defer n.Lock.Unlock()

	if _, exists := n.ledger.Blocks[epoch]; !exists {
		n.ledger.Blocks[epoch] = make(map[uint64]*Block)
		n.ledger.BlockStatus[epoch] = make(map[uint64]uint8)
	}

	proposerID := n.ClusterIndex[block.Proposer]

	// Check if already committed - avoid duplicate statistics
	if n.ledger.BlockStatus[epoch][proposerID] == BlockStatusCommitted {
		n.Logger.Debug("block already committed, skipping", "epoch", epoch, "proposer", block.Proposer)
		return
	}

	compact := *block
	compact.Transactions = nil
	compact.PrevThresholdSig = nil
	n.ledger.Blocks[epoch][proposerID] = &compact
	n.ledger.BlockStatus[epoch][proposerID] = BlockStatusCommitted

	// Update statistics only for first-time commits of real payload blocks from
	// provisioned correct nodes. Synthetic successful-pull placeholders have no
	// transactions and are deliberately rejected by the exact-block parser gate.
	commitTime := time.Now().UnixNano()
	dataSN := epoch*uint64(n.NodeNum) + proposerID
	measuredPayload := epoch >= 1 &&
		epoch <= uint64(n.rounds) &&
		block.Timestamp > 0 &&
		hasTransactions &&
		!n.FaultyNodes[proposerID]
	if measuredPayload {
		n.stats.SetFinalCommitTime(dataSN, commitTime)
	}

	n.Logger.Debug("committed block", "epoch", epoch, "proposer", block.Proposer)
}

// getOrCreateMVBAInstance returns or creates an MVBA instance for the given epoch
func (n *Node) getOrCreateMVBAInstance(epoch uint64) *MVBAInstance {
	n.mvbaLock.Lock()
	defer n.mvbaLock.Unlock()
	if n.mvbaRetired[epoch] {
		return nil
	}

	if inst, exists := n.mvbaInstances[epoch]; exists {
		return inst
	}

	inst := NewMVBAInstance(epoch)
	n.mvbaInstances[epoch] = inst
	return inst
}

func (n *Node) isMVBARetired(epoch uint64) bool {
	n.mvbaLock.RLock()
	defer n.mvbaLock.RUnlock()
	return n.mvbaRetired[epoch]
}

// retireMVBAEpoch stops per-epoch listeners and drops all MVBA/PB/LE state.
// The tombstone prevents delayed messages from recreating a completed epoch.
func (n *Node) retireMVBAEpoch(epoch uint64) {
	n.mvbaLock.Lock()
	if n.mvbaRetired[epoch] {
		n.mvbaLock.Unlock()
		return
	}
	n.mvbaRetired[epoch] = true
	if inst := n.mvbaInstances[epoch]; inst != nil {
		inst.Retire()
	}
	delete(n.mvbaInstances, epoch)
	n.mvbaLock.Unlock()

	n.smvbaFactory.ReleaseEpoch(epoch)
}

// getOrCreateSMVBAPB1 returns or creates a PB1 instance for SMVBA (epoch, view)
func (n *Node) getOrCreateSMVBAPB1(epoch uint64, view uint64) *pb.ProvableBroadcaster {
	return n.smvbaFactory.GetOrCreatePB1(epoch, view)
}

// Stats returns the statistics object for external access
func (n *Node) Stats() *base.Statistics {
	return n.stats
}

// StatisticsFinish returns the channel that signals when statistics are ready
func (n *Node) StatisticsFinish() chan bool {
	return n.statisticsFinish
}
