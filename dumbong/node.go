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

	// Pull mechanism state
	pendingPulls map[uint64]map[uint64]bool // Epoch -> proposer -> pull requested

	// Agreement Process State (SMVBA instances)
	mvbaInstances map[uint64]*MVBAInstance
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
	broadcastDone       chan uint64     // signal when broadcast for an Epoch is done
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
	n.readyToBroadcast = false

	// Initialize pull state
	n.pendingPulls = make(map[uint64]map[uint64]bool)

	// Initialize agreement process state
	n.mvbaInstances = make(map[uint64]*MVBAInstance)
	n.smvbaPB1Instances = make(map[uint64]map[uint64]*pb.ProvableBroadcaster)
	n.smvbaPB2Instances = make(map[uint64]map[uint64]*pb.ProvableBroadcaster)
	n.smvbaLEInstances = make(map[uint64]map[uint64]*le.LeaderElection)

	// Initialize SMVBA component factory
	smvbaConfig := &smvba.ComponentConfig{
		NodeName:             conf.Name,
		ProtocolName:         "DumboNG",
		ClusterAddr:          conf.ClusterAddr,
		ClusterPort:          conf.ClusterPort,
		ClusterAddrWithPorts: conf.ClusterAddrWithPorts,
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
	n.broadcastDone = make(chan uint64)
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

	<-n.broadcastDone
	n.waitUntilAllBlocksCommitted()
	n.calculateAndLogStatistics()
}

// BroadcastProcess runs the continuous broadcast process
// Sender Part - broadcasts TX_{i,s} with 鍗盻{s-1}, waits for 2f+1 VOTE shares
func (n *Node) BroadcastProcess() {
	n.Logger.Info("starting broadcast process")

	// Start continuous broadcasting after initial setup
	//time.Sleep(1 * time.Second)
	n.broadcastLock.Lock()
	n.readyToBroadcast = true
	n.broadcastLock.Unlock()

	// Broadcast slots in sequence
	for Epoch := uint64(1); ; Epoch++ {
		select {
		case <-n.stopChan:
			<-n.broadcastDone
			return
		default:
		}

		// Check if we've produced enough blocks (rounds limit)
		if n.stats.CommittedBlockCount() > int(float64(n.rounds*n.QuorumNum)) || Epoch > uint64(float64(n.rounds)*1.2) {
			n.broadcastDone <- 1
			return
		}

		// Get previous threshold signature 鍗盻{s-1} if Epoch > 1
		var prevThresholdSig []byte
		if Epoch > 1 {
			n.broadcastLock.RLock()
			if n.thresholdSigs[Epoch-1] != nil {
				prevThresholdSig = n.thresholdSigs[Epoch-1][n.Index]
			}
			n.broadcastLock.RUnlock()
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

		// Wait for 2f+1 VOTE messages (threshold signature shares) - event driven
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

			if n.stats.CommittedBlockCount() > int(float64(n.rounds*n.QuorumNum)) {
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
	deadline := time.NewTimer(n.mvbaDecisionTimeout)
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
				"timeout", n.mvbaDecisionTimeout)

			n.broadcastLock.Lock()
			if n.currentMVBAEpoch <= mvbaEpoch {
				n.currentMVBAEpoch = mvbaEpoch + 1
			}
			n.broadcastLock.Unlock()
			return true
		}
	}
}

// waitUntilAllBlocksCommitted waits until all expected blocks are committed
// For Dumbo-NG, we expect (rounds) * NodeNum blocks total
func (n *Node) waitUntilAllBlocksCommitted() {
	// If no rounds limit, never finish automatically
	if n.rounds < 0 {
		return
	}

	if n.NodeNum == 0 {
		return
	}

	expectedBlocks := float64(n.rounds) * float64(n.QuorumNum) * 0.9 // 90% of total blocks

	// Condition check function
	conditionFn := func() bool {
		n.Lock.RLock()
		defer n.Lock.RUnlock()
		return n.stats.CommittedBlockCount() >= int(expectedBlocks)
	}

	// Progress logging function
	logProgressFn := func() {
		n.Lock.RLock()
		committed := n.stats.CommittedBlockCount()
		n.Lock.RUnlock()

		n.Logger.Info("waiting for blocks to commit",
			"committed", committed,
			"expected", expectedBlocks,
			"nextEpoch", n.currentMVBAEpoch)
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
	n.ledger.Blocks[epoch][proposerID] = block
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

	n.ledger.Blocks[epoch][proposerID] = block
	n.ledger.BlockStatus[epoch][proposerID] = BlockStatusCommitted

	// Update statistics (only for first-time commit)
	commitTime := time.Now().UnixNano()
	// Record final commit time
	dataSN := epoch*uint64(n.NodeNum) + proposerID
	n.stats.SetFinalCommitTime(dataSN, commitTime)

	// set MVBA decision timeout based on last agreement time (for next MVBA epoch)
	n.mvbaDecisionTimeout = time.Duration(n.stats.FinalCommitTimes[dataSN]-n.stats.AgreementStartTimes[dataSN])*2 + 1*time.Second

	n.Logger.Debug("committed block", "epoch", epoch, "proposer", block.Proposer)
}

// getOrCreateMVBAInstance returns or creates an MVBA instance for the given epoch
func (n *Node) getOrCreateMVBAInstance(epoch uint64) *MVBAInstance {
	n.mvbaLock.Lock()
	defer n.mvbaLock.Unlock()

	if inst, exists := n.mvbaInstances[epoch]; exists {
		return inst
	}

	inst := NewMVBAInstance(epoch)
	n.mvbaInstances[epoch] = inst
	return inst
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
