package dumbong

import (
	"sync"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/smvba"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/conn"
)

const defaultMVBADecisionTimeout = 5 * time.Second
const defaultPullTimeout = 10 * time.Second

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
// Key difference from sDumbo: broadcast and agreement are decoupled into separate processes
type Node struct {
	*base.BaseNode // Embedded base node with common fields

	useThresholdCrypto bool // whether to use threshold crypto

	ledger *Ledger

	rounds       int    // number of blocks each node should produce
	blockCounter uint64 // counter for blocks produced by this node

	// Broadcast Process State
	broadcastLock        sync.RWMutex
	broadcastQueue       chan *Block                             // queue for blocks to broadcast
	currentEpoch         uint64                                  // current Epoch index for this node
	receivedBlocks       map[uint64]map[uint64]*Block            // Epoch -> proposer -> block
	broadcastVotes       map[uint64]map[uint64]map[string]bool   // Epoch -> proposer -> voter -> voted
	broadcastVoteSigs    map[uint64]map[uint64]map[string][]byte // Epoch -> proposer -> voter -> sig share
	thresholdSigs        map[uint64]map[uint64][]byte            // Epoch -> proposer -> threshold sig (aggregated)
	currentCertVector    CertVector                              // proposer -> (current, digest, Σ)
	orderedIndices       map[uint64]uint64                       // ordered_j: number of batches from sender j totally ordered
	fixedTX              FixedTXRecord                           // fixed-TX_j[slot]: fixed transaction batches
	readyToBroadcast     bool
	lastBroadcastedEpoch map[uint64]uint64        // proposer -> last Epoch we saw from them
	voteReady            map[uint64]chan struct{} // Epoch -> channel to signal votes ready
	broadcastCertified   map[uint64]bool          // own slots whose vote state has been released
	payloadRetention     uint64                   // committed slots retained per proposer for PULL

	// Pull mechanism state
	pendingPulls map[uint64]map[uint64]bool // Epoch -> proposer -> pull requested
	pullTimeout  time.Duration

	// Agreement Process State (SMVBA instances)
	mvbaInstances map[uint64]*MVBAInstance
	mvbaRetired   map[uint64]bool
	mvbaLock      sync.RWMutex

	// SMVBA components (epoch -> view -> instance)
	smvbaPB1Instances map[uint64]map[uint64]*pb.ProvableBroadcaster
	smvbaPB2Instances map[uint64]map[uint64]*pb.ProvableBroadcaster
	smvbaLEInstances  map[uint64]map[uint64]*le.LeaderElection
	smvbaLock         sync.RWMutex

	// SMVBA component factory for managing PB1/PB2/LE instances
	smvbaFactory *smvba.SMVBAComponentFactory

	// Recovery
	recovery *RecoveryState

	// Statistics
	stats            *Statistics
	statisticsFinish chan bool

	// Control channels
	measurementDone     chan struct{} // local measured payload window is complete
	measurementDoneOnce sync.Once
	mvbaReady           chan struct{}   // signal when ready to start next MVBA
	currentMVBAEpoch    uint64          // current MVBA epoch
	mvbaEpochStarted    map[uint64]bool // track which MVBA epochs have started
	mvbaDecisionTimeout time.Duration   // fail-safe timeout while waiting for currentMVBAEpoch to advance
	stopChan            chan struct{}   // signal to stop both processes
}

// NewNode creates a new Dumbo-NG node
func NewNode(conf *config.Config) *Node {
	// Prepare common BaseNode parameters
	newClusterIndex, nodeNum, quorumNum, index := base.PrepareBaseNodeParams(conf)

	// Initialize BaseNode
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
		"DumboNG",
	)
	baseNode.ConfigureSilentFaults(conf.FaultyNumber, conf.FaultyNodes)
	// Add reflectedTypesMap to BaseNode
	baseNode.ReflectedTypesMap = reflectedTypesMap

	n := Node{
		BaseNode:           baseNode,
		useThresholdCrypto: conf.UseThresholdCrypto,
	}

	// Initialize protocol-specific fields
	n.ledger = base.NewCommonLedger()
	n.rounds = conf.Round
	n.blockCounter = 0

	// Initialize broadcast process state
	n.broadcastQueue = make(chan *Block, n.rounds)
	n.currentEpoch = 0
	n.receivedBlocks = make(map[uint64]map[uint64]*Block)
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
	n.lastBroadcastedEpoch = make(map[uint64]uint64)
	n.voteReady = make(map[uint64]chan struct{})
	n.broadcastCertified = make(map[uint64]bool)
	n.payloadRetention = calculatePayloadRetentionSlots(n.ActiveNodeCount(), n.BatchSize, n.TxSize)
	n.readyToBroadcast = false

	// Initialize pull state
	n.pendingPulls = make(map[uint64]map[uint64]bool)
	n.pullTimeout = defaultPullTimeout

	// Initialize agreement process state
	n.mvbaInstances = make(map[uint64]*MVBAInstance)
	n.mvbaRetired = make(map[uint64]bool)
	n.smvbaPB1Instances = make(map[uint64]map[uint64]*pb.ProvableBroadcaster)
	n.smvbaPB2Instances = make(map[uint64]map[uint64]*pb.ProvableBroadcaster)
	n.smvbaLEInstances = make(map[uint64]map[uint64]*le.LeaderElection)

	// Initialize SMVBA component factory
	smvbaConfig := &smvba.ComponentConfig{
		NodeName:             conf.Name,
		ProtocolName:         "DumboNG",
		ClusterAddr:          baseNode.ClusterAddr,
		ClusterPort:          baseNode.ClusterPort,
		ClusterAddrWithPorts: baseNode.ClusterAddrWithPorts,
		GetTransport:         func() *conn.NetworkTransport { return n.Trans },
		NodeNum:              nodeNum,
		QuorumNum:            quorumNum,
		LogLevel:             int(n.Logger.GetLevel()),
		TsPublicKey:          conf.TsPublicKey,
		TsPrivateKey:         conf.TsPrivateKey,
		UseThresholdCrypto:   conf.UseThresholdCrypto,
	}
	n.smvbaFactory = smvba.NewSMVBAComponentFactory(smvbaConfig, smvbaPb1MsgType, smvbaPb2MsgType, smvbaLeMsgType)

	n.recovery = &RecoveryState{
		CallHelpSent:  make(map[uint64]bool),
		HelpReceived:  make(map[uint64]map[string]interface{}),
		MissingEpochs: make([]uint64, 0),
	}

	n.stats = base.NewStatistics()
	n.statisticsFinish = make(chan bool, 1)
	n.measurementDone = make(chan struct{})
	n.mvbaReady = make(chan struct{}, 1)
	n.currentMVBAEpoch = 0
	n.mvbaEpochStarted = make(map[uint64]bool, 100)
	n.mvbaDecisionTimeout = defaultMVBADecisionTimeout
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

	// Start agreement process (SMVBA for each epoch)
	go n.AgreementProcess()

	<-n.measurementDone
	n.calculateAndLogStatistics()
}

// BroadcastProcess advances a sender's slots one at a time. Slot s+1 starts
// only after q=n-f VOTE shares certify slot s, and carries that certificate.
// This sender loop runs independently of the SMVBA agreement process.
func (n *Node) BroadcastProcess() {
	n.Logger.Info("starting broadcast process")

	// Enable the certificate-gated sender loop after initial setup.
	n.broadcastLock.Lock()
	n.readyToBroadcast = true
	n.broadcastLock.Unlock()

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

		// Get previous threshold signature 鍗盻{s-1} if Epoch > 1
		var prevThresholdSig []byte
		if Epoch > 1 {
			n.broadcastLock.Lock()
			if n.thresholdSigs[Epoch-1] != nil {
				prevThresholdSig = append([]byte(nil), n.thresholdSigs[Epoch-1][n.Index]...)
			}
			delete(n.thresholdSigs, Epoch-1)
			n.broadcastLock.Unlock()
		}

		// Create block for current Epoch with 鍗盻{s-1}
		block := n.NewBlockWithSlot(Epoch, prevThresholdSig)
		n.Logger.Debug("broadcasting block", "Epoch", Epoch, "proposer", n.Name,
			"hasPrevSig", len(prevThresholdSig) > 0)

		// Broadcast: PROPOSAL(s, TX_{i,s}, 鍗盻{s-1})
		if err := n.broadcastProposal(block, prevThresholdSig); err != nil {
			n.Logger.Error("failed to broadcast proposal", "Epoch", Epoch, "error", err)
			continue
		}

		// The notification is issued only after the slot certificate is built.
		n.waitForVoteShares(Epoch)
	}
}

// AgreementProcess runs the SMVBA agreement process for each epoch
// This runs independently from the broadcast process
// Each MVBA epoch waits for at least n-f proposers to have new transactions
func (n *Node) AgreementProcess() {
	n.Logger.Info("starting agreement process")

	// Create a ticker to periodically check MVBA readiness
	checkTicker := time.NewTicker(250 * time.Millisecond)
	defer checkTicker.Stop()

	for {
		select {
		case <-n.stopChan:
			// Calculate statistics before exiting
			n.calculateAndLogStatistics()
			return

		case <-checkTicker.C:
			// Periodically check if ready for MVBA
			n.checkAndSignalMVBAReady()

		case <-n.mvbaReady:
			// At least n-f proposers have new transactions (current_j > ordered_j)
			// Start SMVBA for current MVBA epoch
			n.broadcastLock.RLock()
			mvbaEpoch := n.currentMVBAEpoch
			n.broadcastLock.RUnlock()

			n.Logger.Debug("attempting to start SMVBA for MVBA epoch", "mvbaEpoch", mvbaEpoch)

			n.startSMVBA(mvbaEpoch)

			if !n.waitForMVBAEpochAdvance(mvbaEpoch) {
				n.calculateAndLogStatistics()
				return
			}

			// Check if ready for next MVBA
			n.checkAndSignalMVBAReady()

		}
	}
}

// waitForMVBAEpochAdvance waits until currentMVBAEpoch moves past mvbaEpoch.
// If timeout elapses, it force-advances to keep liveness.
func (n *Node) waitForMVBAEpochAdvance(mvbaEpoch uint64) bool {
	n.Lock.RLock()
	decisionTimeout := n.mvbaDecisionTimeout
	n.Lock.RUnlock()
	deadline := time.NewTimer(decisionTimeout)
	defer deadline.Stop()

	checkTicker := time.NewTicker(50 * time.Millisecond)
	defer checkTicker.Stop()

	for {
		select {
		case <-n.stopChan:
			return false
		case <-checkTicker.C:
			n.broadcastLock.RLock()
			advanced := n.currentMVBAEpoch > mvbaEpoch
			n.broadcastLock.RUnlock()
			if advanced {
				return true
			}
		case <-deadline.C:
			n.Logger.Warn("MVBA decision timeout, forcing epoch advance",
				"mvbaEpoch", mvbaEpoch,
				"timeout", decisionTimeout)

			n.broadcastLock.Lock()
			if n.currentMVBAEpoch <= mvbaEpoch {
				n.currentMVBAEpoch = mvbaEpoch + 1
			}
			n.broadcastLock.Unlock()
			n.retireMVBAEpoch(mvbaEpoch)
			return true
		}
	}
}

func (n *Node) signalMeasurementDone() {
	n.measurementDoneOnce.Do(func() {
		close(n.measurementDone)
	})
}

// waitUntilAllBlocksCommitted waits until all expected blocks are committed
// For Dumbo-NG, we expect rounds * active correct proposers real payload blocks.
func (n *Node) waitUntilAllBlocksCommitted() {
	// If no rounds limit, never finish automatically
	if n.rounds < 0 {
		return
	}

	if n.NodeNum == 0 {
		return
	}

	expectedBlocks := n.rounds * n.ActiveNodeCount()

	// Condition check function
	conditionFn := func() bool {
		return n.stats.CommittedBlockCount() >= expectedBlocks
	}

	// Progress logging function
	logProgressFn := func() {
		committed := n.stats.CommittedBlockCount()
		n.broadcastLock.RLock()
		nextEpoch := n.currentMVBAEpoch
		n.broadcastLock.RUnlock()

		n.Logger.Info("waiting for blocks to commit",
			"committed", committed,
			"expected", expectedBlocks,
			"nextEpoch", nextEpoch)
	}

	// Use common wait logic
	n.WaitUntilCondition(conditionFn, logProgressFn, 100*time.Millisecond, 5*time.Second)
}

// Stop stops both processes
func (n *Node) Stop() {
	close(n.stopChan)
	if n.Trans != nil {
		_ = n.Trans.Close()
	}
}

// calculateAndLogStatistics calculates and logs performance metrics
func (n *Node) calculateAndLogStatistics() {
	// Call base method for common statistics
	n.BaseNode.CalculateAndLogStatistics(n.stats, n.BatchSize, uint64(n.rounds), n.statisticsFinish)
}

// NewBlockWithSlot creates a new block for the given Epoch with previous threshold signature
func (n *Node) NewBlockWithSlot(Epoch uint64, prevThresholdSig []byte) *Block {
	tx := utils.GenerateTX(n.TxSize)
	batch := make([][]byte, n.BatchSize)
	for i := 0; i < n.BatchSize; i++ {
		batch[i] = tx
	}
	return &Block{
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
		len(block.Transactions) > 0 &&
		!n.FaultyNodes[proposerID]
	if measuredPayload {
		n.stats.SetFinalCommitTime(dataSN, commitTime)
	}

	// set MVBA decision timeout based on last agreement time (for next MVBA epoch)
	if measuredPayload {
		latency, ok := n.stats.BlockLatency(dataSN)
		if !ok {
			n.Logger.Debug("measured block is missing a positive broadcast-to-commit interval",
				"epoch", epoch, "proposer", block.Proposer)
		} else {
			n.mvbaDecisionTimeout = latency*2 + time.Second
		}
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
	n.broadcastLock.Lock()
	delete(n.mvbaEpochStarted, epoch)
	n.broadcastLock.Unlock()
}

// getOrCreateSMVBAPB1 returns or creates a PB1 instance for SMVBA (epoch, view)
func (n *Node) getOrCreateSMVBAPB1(epoch uint64, view uint64) *pb.ProvableBroadcaster {
	return n.smvbaFactory.GetOrCreatePB1(epoch, view)
}

// getOrCreateSMVBAPB2 returns or creates a PB2 instance for SMVBA (epoch, view)
func (n *Node) getOrCreateSMVBAPB2(epoch uint64, view uint64) *pb.ProvableBroadcaster {
	return n.smvbaFactory.GetOrCreatePB2(epoch, view)
}

// getOrCreateSMVBALE returns or creates a leader election instance for SMVBA (epoch, view)
func (n *Node) getOrCreateSMVBALE(epoch uint64, view uint64) *le.LeaderElection {
	return n.smvbaFactory.GetOrCreateLE(epoch, view)
}

// Stats returns the statistics object for external access
func (n *Node) Stats() *base.Statistics {
	return n.stats
}

// StatisticsFinish returns the channel that signals when statistics are ready
func (n *Node) StatisticsFinish() chan bool {
	return n.statisticsFinish
}
