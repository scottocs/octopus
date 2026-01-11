package dumbong

import (
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/config"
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

// buildSMVBAInstanceName constructs the instance name for SMVBA components
func (n *Node) buildSMVBAInstanceName(epoch, view uint64, component string) string {
	return fmt.Sprintf("DumboNG-r%d-v%d-smvba-%s-%s", epoch, view, component, n.Name)
}

// getOrCreateSMVBAPB1 returns or creates a PB1 instance for SMVBA (epoch, view)
func (n *Node) getOrCreateSMVBAPB1(epoch uint64, view uint64) *pb.ProvableBroadcaster {
	n.smvbaLock.Lock()
	defer n.smvbaLock.Unlock()

	if _, exists := n.smvbaPB1Instances[epoch]; !exists {
		n.smvbaPB1Instances[epoch] = make(map[uint64]*pb.ProvableBroadcaster)
	}

	if inst, exists := n.smvbaPB1Instances[epoch][view]; exists {
		return inst
	}

	f := n.NodeNum - n.QuorumNum
	local := n.ClusterAddr[n.Name] + ":" + strconv.Itoa(n.ClusterPort[n.Name])

	inst := pb.NewPBer(
		n.Name,
		n.buildSMVBAInstanceName(epoch, view, "pb1"),
		local,
		n.ClusterAddr,
		n.ClusterPort,
		n.ClusterAddrWithPorts,
		smvbaPb1MsgType,
		n.Trans,
		f, n.NodeNum, int(n.Logger.GetLevel()),
		n.TsPublicKey,
		n.TsPrivateKey,
	)

	n.smvbaPB1Instances[epoch][view] = inst
	return inst
}

// getOrCreateSMVBAPB2 returns or creates a PB2 instance for SMVBA (epoch, view)
func (n *Node) getOrCreateSMVBAPB2(epoch uint64, view uint64) *pb.ProvableBroadcaster {
	n.smvbaLock.Lock()
	defer n.smvbaLock.Unlock()

	if _, exists := n.smvbaPB2Instances[epoch]; !exists {
		n.smvbaPB2Instances[epoch] = make(map[uint64]*pb.ProvableBroadcaster)
	}

	if inst, exists := n.smvbaPB2Instances[epoch][view]; exists {
		return inst
	}

	f := n.NodeNum - n.QuorumNum
	local := n.ClusterAddr[n.Name] + ":" + strconv.Itoa(n.ClusterPort[n.Name])

	inst := pb.NewPBer(
		n.Name,
		n.buildSMVBAInstanceName(epoch, view, "pb2"),
		local,
		n.ClusterAddr,
		n.ClusterPort,
		n.ClusterAddrWithPorts,
		smvbaPb2MsgType,
		n.Trans,
		f, n.NodeNum, int(n.Logger.GetLevel()),
		n.TsPublicKey,
		n.TsPrivateKey,
	)

	n.smvbaPB2Instances[epoch][view] = inst
	return inst
}

// getOrCreateSMVBALE returns or creates a leader election instance for SMVBA (epoch, view)
func (n *Node) getOrCreateSMVBALE(epoch uint64, view uint64) *le.LeaderElection {
	n.smvbaLock.Lock()
	defer n.smvbaLock.Unlock()

	if _, exists := n.smvbaLEInstances[epoch]; !exists {
		n.smvbaLEInstances[epoch] = make(map[uint64]*le.LeaderElection)
	}

	if inst, exists := n.smvbaLEInstances[epoch][view]; exists {
		return inst
	}

	f := n.NodeNum - n.QuorumNum
	local := n.ClusterAddr[n.Name] + ":" + strconv.Itoa(n.ClusterPort[n.Name])

	inst := le.NewLeaderElection(
		n.Name,
		n.buildSMVBAInstanceName(epoch, view, "le"),
		local,
		n.ClusterAddr,
		n.ClusterPort,
		n.ClusterAddrWithPorts,
		smvbaLeMsgType,
		n.Trans,
		f, n.NodeNum, int(n.Logger.GetLevel()),
		n.TsPublicKey,
		n.TsPrivateKey,
	)

	n.smvbaLEInstances[epoch][view] = inst
	return inst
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

// extractEpochViewFromPBName extracts epoch and view from PB name
func extractEpochViewFromPBName(pbname string) (epoch uint64, view uint64, err error) {
	const prefix = "DumboNG-r"
	idx := 0
	for idx <= len(pbname)-len(prefix) {
		if pbname[idx:idx+len(prefix)] == prefix {
			break
		}
		idx++
	}

	if idx > len(pbname)-len(prefix) {
		return 0, 0, fmt.Errorf("invalid PB name format: %s", pbname)
	}

	if _, err := fmt.Sscanf(pbname[idx+len(prefix):], "%d-v%d", &epoch, &view); err != nil {
		return 0, 0, fmt.Errorf("failed to parse epoch and view from PB name %s: %v", pbname, err)
	}

	return epoch, view, nil
}

// extractEpochViewFromLEName extracts epoch and view from LE name
func extractEpochViewFromLEName(lename string) (epoch uint64, view uint64, err error) {
	const prefix = "DumboNG-r"
	idx := 0
	for idx <= len(lename)-len(prefix) {
		if lename[idx:idx+len(prefix)] == prefix {
			break
		}
		idx++
	}

	if idx > len(lename)-len(prefix) {
		return 0, 0, fmt.Errorf("invalid LE name format: %s", lename)
	}

	if _, err := fmt.Sscanf(lename[idx+len(prefix):], "%d-v%d", &epoch, &view); err != nil {
		return 0, 0, fmt.Errorf("failed to parse epoch and view from LE name %s: %v", lename, err)
	}

	return epoch, view, nil
}

// resetViewState resets the view-specific state when entering a new view
func (n *Node) resetViewState(mvbaInst *MVBAInstance) {
	mvbaInst.PB1ValueReceived = make(map[string]bool)
	mvbaInst.pb1LockReceived = make(map[string]*BroadcastVoteMsg)
	mvbaInst.PB1Values = make(map[string][]byte)
	mvbaInst.PB2ValueReceived = make(map[string]*FINISHMsg)
	mvbaInst.PB2LockReceived = make(map[string]bool)

	mvbaInst.LockedValue = nil
	mvbaInst.LockedSigma1 = nil

	mvbaInst.DoneReceived = make(map[string]bool)
	mvbaInst.LeaderDecided = false
	mvbaInst.ElectedLeader = 0

	mvbaInst.PrevoteReceived = make(map[string]*PREVOTEMsg)
	mvbaInst.PrevoteYesCount = 0
	mvbaInst.PrevoteNoCount = 0

	mvbaInst.VoteReceived = make(map[string]*VOTEMsg)
	mvbaInst.VoteYesCount = 0
	mvbaInst.VoteNoCount = 0
	mvbaInst.Stage2Shares = make(map[string][]byte)

	mvbaInst.HaltReceived = make(map[string]*HALTMsg)
	mvbaInst.Halted = false
	mvbaInst.HaltSent = false

	mvbaInst.Status = MVBAStatusFinish

	n.Logger.Debug("reset view state for new view", "epoch", mvbaInst.ID, "newView", mvbaInst.View)
}

// calculateAndLogStatistics calculates and logs performance metrics
func (n *Node) calculateAndLogStatistics() {
	start := n.stats.StartTime.UnixNano()

	// Calculate statistics
	n.Lock.Lock()
	commitCount := len(n.stats.CommitTimes)
	blockNum := len(n.stats.BlockLatencies)
	if commitCount == 0 || blockNum == 0 {
		n.Lock.Unlock()
		n.Logger.Warn("no committed blocks; skipping metrics", "rounds", n.rounds)
		return
	}
	end := n.stats.CommitTimes[commitCount-1]
	totalTime := int64(0)
	for _, t := range n.stats.BlockLatencies {
		totalTime += t
	}
	n.Lock.Unlock()

	pastTime := float64(end-start) / 1e9
	if pastTime <= 0 {
		pastTime = 1
	}
	throughput := float64(blockNum*n.BatchSize) / pastTime
	latency := float64(totalTime) / 1e9 / float64(blockNum)

	n.Logger.Info("the average", "latency", latency, "throughput", throughput)
	n.Logger.Info("the total commit", "block number", blockNum, "time", pastTime)

	n.statisticsFinish <- true
}

// verifySigED25519, IsFaultyNode, StartP2PListen, EstablishP2PConns are now inherited from BaseNode
