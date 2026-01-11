package dumbong

import (
	"fmt"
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

// Node represents a Dumbo-NG node
// Key difference from sDumbo: broadcast and agreement are decoupled into separate processes
type Node struct {
	*base.BaseNode // Embedded base node with common fields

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
	nextEpoch        chan uint64
	mvbaReady        chan struct{}   // signal when ready to start next MVBA
	currentMVBAEpoch uint64          // current MVBA epoch
	mvbaEpochStarted map[uint64]bool // track which MVBA epochs have started
	stopChan         chan struct{}   // signal to stop both processes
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
		conf.LogLevel,
		"DumboNG",
	)
	// Add reflectedTypesMap to BaseNode
	baseNode.ReflectedTypesMap = reflectedTypesMap

	n := Node{
		BaseNode: baseNode,
	}

	// Initialize protocol-specific fields
	n.ledger = base.NewCommonLedger()
	n.rounds = conf.Round
	n.blockCounter = 0

	// Initialize broadcast process state
	n.broadcastQueue = make(chan *Block, 100)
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
	}
	n.smvbaFactory = smvba.NewSMVBAComponentFactory(smvbaConfig, smvbaPb1MsgType, smvbaPb2MsgType, smvbaLeMsgType)

	n.recovery = &RecoveryState{
		CallHelpSent:  make(map[uint64]bool),
		HelpReceived:  make(map[uint64]map[string]interface{}),
		MissingEpochs: make([]uint64, 0),
	}

	n.stats = base.NewStatistics()
	n.statisticsFinish = make(chan bool, 1)
	n.nextEpoch = make(chan uint64, 100)
	n.mvbaReady = make(chan struct{}, 10)
	n.currentMVBAEpoch = 0
	n.mvbaEpochStarted = make(map[uint64]bool)
	n.stopChan = make(chan struct{})

	return &n
}

// Start starts both broadcast and agreement processes
func (n *Node) Start() {
	n.stats.StartTime = time.Now()

	// Start message handling loop
	go n.HandleMsgLoop()

	// Start broadcast process (continuous broadcasting)
	go n.BroadcastProcess()

	// Start agreement process (SMVBA for each epoch)
	go n.AgreementProcess()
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
	for Epoch := uint64(0); ; Epoch++ {
		select {
		case <-n.stopChan:
			return
		default:
		}

		// Check if we've produced enough blocks (rounds limit)
		if n.rounds >= 0 && Epoch > uint64(n.rounds) {
			return
		}

		// Get previous threshold signature 鍗盻{s-1} if Epoch > 0
		var prevThresholdSig []byte
		if Epoch > 0 {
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

	mvbaEpochsCompleted := uint64(0)

	for {
		select {
		case <-n.stopChan:
			// Calculate statistics before exiting
			n.calculateAndLogStatistics()
			return

		case <-n.mvbaReady:
			// At least n-f proposers have new transactions (current_j > ordered_j)
			// Start SMVBA for current MVBA epoch
			mvbaEpoch := n.currentMVBAEpoch

			n.Logger.Debug("starting SMVBA for MVBA epoch", "mvbaEpoch", mvbaEpoch)
			n.startSMVBA(mvbaEpoch)

			// Wait for this MVBA epoch to complete
			<-n.nextEpoch
			mvbaEpochsCompleted++

			// Move to next MVBA epoch
			n.broadcastLock.Lock()
			n.currentMVBAEpoch++
			n.broadcastLock.Unlock()

			// Check if all transactions have been ordered
			// When rounds limit is set, finish if we've ordered all expected transactions
			if n.shouldFinishAgreement() {
				n.calculateAndLogStatistics()
				return
			}

			// Check immediately if ready for next MVBA
			n.checkAndSignalMVBAReady()
		}
	}
}

// shouldFinishAgreement checks if agreement process should finish
// Returns true when all nodes have ordered all their broadcast transactions
func (n *Node) shouldFinishAgreement() bool {
	// If no rounds limit, never finish automatically
	if n.rounds < 0 {
		return false
	}

	n.broadcastLock.RLock()
	defer n.broadcastLock.RUnlock()

	// Check if all nodes have ordered up to the rounds limit
	// Each node broadcasts slot 0 to rounds (inclusive)
	expectedMaxSlot := uint64(n.rounds)

	for nodeID := 0; nodeID < n.NodeNum; nodeID++ {
		ordered := n.orderedIndices[uint64(nodeID)]
		if ordered < expectedMaxSlot {
			n.Logger.Debug("node still has unordered transactions",
				"nodeID", nodeID, "ordered", ordered, "expected", expectedMaxSlot)
			return false
		}
	}

	n.Logger.Debug("all nodes have ordered all transactions", "expectedMaxSlot", expectedMaxSlot)
	return true
}

// Stop stops both processes
func (n *Node) Stop() {
	close(n.stopChan)
	if n.Trans != nil {
		_ = n.Trans.Close()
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
	latency := time.Now().UnixNano() - block.Timestamp
	n.stats.BlockLatencies = append(n.stats.BlockLatencies, latency)
	n.stats.CommitTimes = append(n.stats.CommitTimes, time.Now().UnixNano())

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

// NewBlock creates a new block for the given epoch
// Each block contains TX with format "TX_nodeIndex_blockIndex"
func (n *Node) NewBlock(epoch uint64) *Block {
	var batch [][]byte
	// Generate TX with format: TX_nodeIndex_blockIndex
	txName := fmt.Sprintf("TX_%d_%d", n.Index, epoch)
	for i := 0; i < n.BatchSize; i++ {
		batch = append(batch, []byte(txName))
	}
	timestamp := time.Now().UnixNano()
	return &Block{
		Proposer:     n.Name,
		Transactions: batch,
		Timestamp:    timestamp,
		Epoch:        epoch,
		ProposerID:   n.Index,
	}
}

// NewBlockWithSlot creates a new block for the given Epoch with previous threshold signature
func (n *Node) NewBlockWithSlot(Epoch uint64, prevThresholdSig []byte) *Block {
	tx := utils.GenerateTX(20)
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

// waitForVoteShares waits for 2f+1 VOTE messages using channel notification
func (n *Node) waitForVoteShares(Epoch uint64) {
	// Create channel for this Epoch if needed
	n.broadcastLock.Lock()
	if n.voteReady[Epoch] == nil {
		n.voteReady[Epoch] = make(chan struct{}, 1)
	}
	voteChan := n.voteReady[Epoch]
	n.broadcastLock.Unlock()

	// Wait for notification or timeout
	select {
	case <-voteChan:
		n.Logger.Debug("received vote ready signal", "Epoch", Epoch)
	case <-time.After(5 * time.Second):
		n.Logger.Warn("timeout waiting for vote shares", "Epoch", Epoch)
	}
}

// aggregateThresholdSigLocked aggregates threshold signature shares (caller must hold lock)
func (n *Node) aggregateThresholdSigLocked(Epoch uint64, proposerID uint64) {
	if n.broadcastVoteSigs[Epoch] == nil || n.broadcastVoteSigs[Epoch][proposerID] == nil {
		return
	}

	sigShares := n.broadcastVoteSigs[Epoch][proposerID]
	shares := make([][]byte, 0, len(sigShares))
	for _, share := range sigShares {
		shares = append(shares, share)
	}

	// Aggregate shares into threshold signature
	// For now, we concatenate shares (in real implementation, would use threshold sig scheme)
	thresholdSig := make([]byte, 0)
	for _, share := range shares {
		thresholdSig = append(thresholdSig, share...)
	}

	if n.thresholdSigs[Epoch] == nil {
		n.thresholdSigs[Epoch] = make(map[uint64][]byte)
	}
	n.thresholdSigs[Epoch][proposerID] = thresholdSig

	n.Logger.Debug("aggregated threshold signature", "Epoch", Epoch, "proposer", proposerID,
		"sigLen", len(thresholdSig))
}

// resetViewState resets the view-specific state when entering a new view
func (n *Node) resetViewState(mvbaInst *MVBAInstance) {
	// Use common reset logic from BaseMVBAInstance
	mvbaInst.BaseMVBAInstance.ResetViewState()

	// Reset protocol-specific fields
	mvbaInst.pb1LockReceived = make(map[string]*BroadcastVoteMsg)

	n.Logger.Debug("reset view state for new view", "epoch", mvbaInst.ID, "newView", mvbaInst.View)
}

// calculateAndLogStatistics calculates and logs performance metrics
func (n *Node) calculateAndLogStatistics() {
	// Calculate statistics using common method
	n.Lock.Lock()
	metrics := n.stats.CalculateMetrics(n.BatchSize)
	n.Lock.Unlock()

	if metrics.BlockNum == 0 {
		n.Logger.Warn("no committed blocks; skipping metrics", "rounds", n.rounds)
		return
	}

	n.Logger.Info("the average", "latency", metrics.Latency, "throughput", metrics.Throughput)
	n.Logger.Info("the total commit", "block number", metrics.BlockNum, "time", metrics.PastTime)

	n.statisticsFinish <- true
}
